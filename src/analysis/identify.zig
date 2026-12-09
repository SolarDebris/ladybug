//! `ladybug identify` (PLAN.md M28 RH-3): name the library functions of a
//! stripped image from signatures -- FLIRT's idea. A signature is a
//! function's bytes as its library object holds them, with every byte a
//! relocation rewrites masked, its size, a CRC-32 over the whole of it
//! (masked bytes zeroed) and the names it calls at which offsets. The
//! signatures come from objects this repository's toolchains compile
//! (tools/sigs/: newlib, libgcc, STM32 HAL, ESP-IDF with FreeRTOS), pinned
//! to their source versions, and are compiled into the binary
//! (src/analysis/sigs/*.sig; `--sigs FILE` adds more).
//!
//! The match: every aligned offset of the image's code is looked up by
//! four unmasked bytes near a signature's start; a candidate whose prefix
//! and CRC agree is a match. Functions too short to be told apart by their
//! bytes (fewer than `min_bytes` unmasked: a `bx lr`, a getter) are not
//! scanned for; they are named only through the call graph -- a matched
//! function's call at offset N to `foo` names the callee `foo`, its bytes
//! checked against foo's signature where there is one. The same call
//! references break ties between signatures whose bytes are the same
//! (wrappers that differ only in what they call). Overlapping matches go
//! to the one with more unmasked bytes.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const loader = @import("../core/loader.zig");
const formats = @import("../core/image_formats.zig");
const basefind = @import("basefind.zig");
const agent_json = @import("../frontend/agent_json.zig");

pub const schema = "ladybug.identify/1";

/// The instruction sets signatures are for.
pub const Isa = enum {
    thumb,
    arm,
    aarch64,
    riscv32,
    riscv64,
    mips,
    mipsel,
    x86,
    x86_64,
    xtensa,

    pub fn parse(s: []const u8) ?Isa {
        return std.meta.stringToEnum(Isa, s);
    }

    /// Where a function may start.
    pub fn alignment(self: Isa) u8 {
        return switch (self) {
            .thumb, .riscv32, .riscv64 => 2,
            .arm, .aarch64, .mips, .mipsel => 4,
            .x86, .x86_64, .xtensa => 1,
        };
    }

    pub fn big(self: Isa) bool {
        return self == .mips;
    }
};

/// How a signature's call is encoded (tools/sigs/gen_sigs.py's kinds).
pub const RefKind = enum { t, a, j, c, cj, w, m26, x };

pub const Ref = struct { off: u32, kind: RefKind, name: []const u8 };

pub const PREFIX = 32;

pub const Sig = struct {
    name: []const u8,
    local: bool,
    size: u32,
    crc: u32,
    /// The first min(size, 32) bytes; `pmask` bit i set: byte i masked.
    prefix: [PREFIX]u8,
    pmask: u32,
    /// Masked runs, (offset, length).
    masks: []const [2]u32,
    refs: []const Ref,
    lib: u16,
    isa: Isa,
    /// Unmasked bytes.
    strong: u32,
    /// The offset of the first four unmasked bytes within the prefix's
    /// first 20, or null: the scan's key.
    anchor: ?u8,
};

pub const ParseError = error{ BadSignature, OutOfMemory };

/// A set of signature files.
pub const Db = struct {
    arena: std.heap.ArenaAllocator,
    sigs: std.ArrayList(Sig) = .empty,
    libs: std.ArrayList(Lib) = .empty,
    /// (isa, anchor, word) -> range of `order`.
    index: std.AutoHashMapUnmanaged(u64, [2]u32) = .empty,
    order: []u32 = &.{},
    /// Per isa: the anchors any signature uses, as a bit set.
    anchors: [@typeInfo(Isa).@"enum".fields.len]u32 = @splat(0),
    by_name: std.StringHashMapUnmanaged(u32) = .empty,
    name_next: []u32 = &.{},
    /// A function's other names (`@alias NAME OTHER`: an older HAL's or
    /// CMSIS's name for the same code).
    aliases: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .empty,
    built: bool = false,

    pub const Lib = struct { text: []const u8, isa: Isa, count: u32 = 0 };

    pub fn init(gpa: Allocator) Db {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(self: *Db) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Add a signature file's text. `line` gets the failing line's number.
    pub fn load(self: *Db, text: []const u8, line: *usize) ParseError!void {
        const a = self.arena.allocator();
        self.built = false;
        var isa: ?Isa = null;
        var lib: ?u16 = null;
        var it = std.mem.splitScalar(u8, text, '\n');
        line.* = 0;
        while (it.next()) |raw| {
            line.* += 1;
            const l = std.mem.trim(u8, raw, " \r\t");
            if (l.len == 0 or l[0] == '#') continue;
            if (std.mem.startsWith(u8, l, "@arch ")) {
                isa = Isa.parse(std.mem.trim(u8, l[6..], " ")) orelse return error.BadSignature;
                lib = null;
                continue;
            }
            if (std.mem.startsWith(u8, l, "@lib ")) {
                const i = isa orelse return error.BadSignature;
                try self.libs.append(a, .{ .text = try a.dupe(u8, l[5..]), .isa = i });
                lib = @intCast(self.libs.items.len - 1);
                continue;
            }
            const li = lib orelse return error.BadSignature;
            if (std.mem.startsWith(u8, l, "@alias ")) {
                var f = std.mem.tokenizeScalar(u8, l[7..], ' ');
                const name = f.next() orelse return error.BadSignature;
                const other = f.next() orelse return error.BadSignature;
                const g = try self.aliases.getOrPut(a, try a.dupe(u8, name));
                if (!g.found_existing) g.value_ptr.* = .empty;
                try g.value_ptr.append(a, try a.dupe(u8, other));
                continue;
            }
            try self.sigs.append(a, try parseLine(a, l, isa.?, li));
            self.libs.items[li].count += 1;
        }
    }

    /// Build the scan's index (after the last `load`).
    pub fn build(self: *Db) Allocator.Error!void {
        const a = self.arena.allocator();
        const n = self.sigs.items.len;
        const Keyed = struct { key: u64, idx: u32 };
        var keyed = try a.alloc(Keyed, n);
        var m: usize = 0;
        self.anchors = @splat(0);
        for (self.sigs.items, 0..) |s, i| {
            const k = s.anchor orelse continue;
            keyed[m] = .{ .key = key(s.isa, k, std.mem.readInt(u32, s.prefix[k..][0..4], .little)), .idx = @intCast(i) };
            m += 1;
            self.anchors[@intFromEnum(s.isa)] |= @as(u32, 1) << @intCast(k);
        }
        keyed = keyed[0..m];
        std.mem.sort(Keyed, keyed, {}, struct {
            fn lt(_: void, x: Keyed, y: Keyed) bool {
                return x.key < y.key or (x.key == y.key and x.idx < y.idx);
            }
        }.lt);
        self.order = try a.alloc(u32, m);
        self.index = .empty;
        var i: usize = 0;
        while (i < m) {
            var j = i;
            while (j < m and keyed[j].key == keyed[i].key) : (j += 1) self.order[j] = keyed[j].idx;
            try self.index.put(a, keyed[i].key, .{ @intCast(i), @intCast(j) });
            i = j;
        }
        self.name_next = try a.alloc(u32, n);
        self.by_name = .empty;
        var k: usize = n;
        while (k > 0) {
            k -= 1;
            const g = try self.by_name.getOrPut(a, self.sigs.items[k].name);
            self.name_next[k] = if (g.found_existing) g.value_ptr.* else NONE;
            g.value_ptr.* = @intCast(k);
        }
        self.built = true;
    }

    fn key(isa: Isa, anchor: u8, word: u32) u64 {
        return @as(u64, @intFromEnum(isa)) << 40 | @as(u64, anchor) << 32 | word;
    }

    /// A function's other names.
    pub fn aliasesOf(self: *const Db, name: []const u8) []const []const u8 {
        return if (self.aliases.get(name)) |l| l.items else &.{};
    }

    /// The signatures for `isa`.
    pub fn count(self: *const Db, isa: Isa) usize {
        var n: usize = 0;
        for (self.libs.items) |l| {
            if (l.isa == isa) n += l.count;
        }
        return n;
    }
};

const NONE = std.math.maxInt(u32);

fn hexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// How many bytes the mask runs (`off`, `len`, each inside the function)
/// cover, a byte under two runs counted once (M32 BUG-3: subtracting
/// each run's length underflowed on overlapping runs).
fn maskedBytes(a: Allocator, runs: []const [2]u32) Allocator.Error!u32 {
    const sorted = try a.dupe([2]u32, runs);
    defer a.free(sorted);
    std.mem.sort([2]u32, sorted, {}, struct {
        fn lt(_: void, x: [2]u32, y: [2]u32) bool {
            return x[0] < y[0];
        }
    }.lt);
    var total: u32 = 0;
    var end: u32 = 0; // one past the last byte counted
    for (sorted) |r| {
        const lo = @max(r[0], end);
        const hi = r[0] + r[1]; // within the function: checked by the caller
        if (hi <= lo) continue;
        total += hi - lo;
        end = hi;
    }
    return total;
}

fn parseLine(a: Allocator, l: []const u8, isa: Isa, lib: u16) ParseError!Sig {
    var f = std.mem.tokenizeScalar(u8, l, ' ');
    var name = f.next() orelse return error.BadSignature;
    const size_s = f.next() orelse return error.BadSignature;
    const crc_s = f.next() orelse return error.BadSignature;
    const pre_s = f.next() orelse return error.BadSignature;
    const mask_s = f.next() orelse return error.BadSignature;
    const refs_s = f.next() orelse return error.BadSignature;
    const local = name[0] == '*';
    if (local) name = name[1..];
    if (name.len == 0) return error.BadSignature;
    const size = std.fmt.parseInt(u32, size_s, 16) catch return error.BadSignature;
    const crc = std.fmt.parseInt(u32, crc_s, 16) catch return error.BadSignature;
    var s = Sig{
        .name = try a.dupe(u8, name),
        .local = local,
        .size = size,
        .crc = crc,
        .prefix = @splat(0),
        .pmask = 0,
        .masks = &.{},
        .refs = &.{},
        .lib = lib,
        .isa = isa,
        .strong = size,
        .anchor = null,
    };
    if (pre_s.len % 2 != 0 or pre_s.len / 2 > PREFIX or pre_s.len / 2 != @min(size, PREFIX)) return error.BadSignature;
    var i: usize = 0;
    while (i < pre_s.len / 2) : (i += 1) {
        const p = pre_s[i * 2 ..][0..2];
        if (p[0] == '.' and p[1] == '.') {
            s.pmask |= @as(u32, 1) << @intCast(i);
            continue;
        }
        const hi = hexNibble(p[0]) orelse return error.BadSignature;
        const lo = hexNibble(p[1]) orelse return error.BadSignature;
        s.prefix[i] = hi << 4 | lo;
    }
    if (!std.mem.eql(u8, mask_s, "-")) {
        var runs: std.ArrayList([2]u32) = .empty;
        var mi = std.mem.splitScalar(u8, mask_s, ',');
        while (mi.next()) |r| {
            const plus = std.mem.indexOfScalar(u8, r, '+') orelse return error.BadSignature;
            const off = std.fmt.parseInt(u32, r[0..plus], 16) catch return error.BadSignature;
            const len = std.fmt.parseInt(u32, r[plus + 1 ..], 16) catch return error.BadSignature;
            if (off >= size or len > size - off) return error.BadSignature;
            try runs.append(a, .{ off, len });
        }
        s.masks = try runs.toOwnedSlice(a);
        s.strong = size - try maskedBytes(a, s.masks);
    }
    if (!std.mem.eql(u8, refs_s, "-")) {
        var refs: std.ArrayList(Ref) = .empty;
        var ri = std.mem.splitScalar(u8, refs_s, ',');
        while (ri.next()) |r| {
            var p = std.mem.splitScalar(u8, r, ':');
            const off = std.fmt.parseInt(u32, p.next() orelse return error.BadSignature, 16) catch return error.BadSignature;
            const kind = std.meta.stringToEnum(RefKind, p.next() orelse return error.BadSignature) orelse return error.BadSignature;
            const nm = p.rest();
            if (nm.len == 0 or off >= size) return error.BadSignature;
            try refs.append(a, .{ .off = off, .kind = kind, .name = try a.dupe(u8, nm) });
        }
        s.refs = try refs.toOwnedSlice(a);
    }
    // The anchor: four unmasked bytes, as early as possible.
    const plen: usize = @min(size, PREFIX);
    var k: usize = 0;
    while (k + 4 <= plen and k <= 20) : (k += 1) {
        if ((s.pmask >> @intCast(k)) & 0xf == 0) {
            s.anchor = @intCast(k);
            break;
        }
    }
    return s;
}

// -- the image ----------------------------------------------------------------

/// The image's bytes by address.
pub const Mem = struct {
    segs: []const loader.Segment,

    pub fn read(self: Mem, addr: u64, len: usize) ?[]const u8 {
        for (self.segs) |s| {
            if (addr >= s.addr and addr - s.addr <= s.data.len and len <= s.data.len - (addr - s.addr)) {
                const o: usize = @intCast(addr - s.addr);
                return s.data[o..][0..len];
            }
        }
        return null;
    }

    pub fn word(self: Mem, addr: u64, big: bool) ?u32 {
        const b = self.read(addr, 4) orelse return null;
        return std.mem.readInt(u32, b[0..4], if (big) .big else .little);
    }

    pub fn contains(self: Mem, addr: u64) bool {
        return self.read(addr, 1) != null;
    }
};

fn sext(v: u64, bits: u6) i64 {
    const sh: u6 = @intCast(64 - @as(u7, bits));
    return @as(i64, @bitCast(v << sh)) >> sh;
}

/// Where a call reference at `at` goes: the relocation's arithmetic
/// undone. Null when the bytes there are not that kind of instruction.
pub fn refTarget(mem: Mem, kind: RefKind, at: u64, big: bool) ?u64 {
    switch (kind) {
        .t => {
            const b = mem.read(at, 4) orelse return null;
            const h1: u32 = std.mem.readInt(u16, b[0..2], .little);
            const h2: u32 = std.mem.readInt(u16, b[2..4], .little);
            if (h1 & 0xf800 != 0xf000) return null;
            const op = h2 & 0xd000;
            if (op != 0xd000 and op != 0x9000) return null; // BL, B.W (not BLX)
            const s = (h1 >> 10) & 1;
            const j1 = (h2 >> 13) & 1;
            const j2 = (h2 >> 11) & 1;
            const i_1 = ~(j1 ^ s) & 1;
            const i_2 = ~(j2 ^ s) & 1;
            const imm: u64 = s << 24 | i_1 << 23 | i_2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1;
            return @bitCast(@as(i64, @bitCast(at + 4)) +% sext(imm, 25));
        },
        .a => {
            const w = mem.word(at, big) orelse return null;
            if ((w >> 25) & 7 != 5 or w >> 28 == 0xf) return null;
            return @bitCast(@as(i64, @bitCast(at + 8)) +% sext(@as(u64, w & 0xff_ffff) << 2, 26));
        },
        .j => {
            const w = mem.word(at, false) orelse return null;
            if (w & 0x7f != 0x6f) return null;
            const imm: u64 = @as(u64, (w >> 31) & 1) << 20 | @as(u64, (w >> 21) & 0x3ff) << 1 | @as(u64, (w >> 20) & 1) << 11 | @as(u64, (w >> 12) & 0xff) << 12;
            return @bitCast(@as(i64, @bitCast(at)) +% sext(imm, 21));
        },
        .c => {
            const b = mem.read(at, 8) orelse return null;
            const hi = std.mem.readInt(u32, b[0..4], .little);
            const lo = std.mem.readInt(u32, b[4..8], .little);
            if (hi & 0x7f != 0x17 or lo & 0x7f != 0x67) return null;
            const off = sext(hi & 0xffff_f000, 32) + sext(lo >> 20, 12);
            return @bitCast(@as(i64, @bitCast(at)) +% off);
        },
        .cj => {
            const b = mem.read(at, 2) orelse return null;
            const h: u64 = std.mem.readInt(u16, b[0..2], .little);
            if (h & 3 != 1 or (h >> 13) & 3 != 1) return null; // C.J (101), C.JAL (001)
            const imm = ((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4 | ((h >> 9) & 3) << 8 | ((h >> 8) & 1) << 10 |
                ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7 | ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5;
            return @bitCast(@as(i64, @bitCast(at)) +% sext(imm, 12));
        },
        .w => return if (mem.word(at, big)) |w| w else null,
        .m26 => {
            const w = mem.word(at, big) orelse return null;
            return ((at + 4) & 0xf000_0000) | @as(u64, w & 0x3ff_ffff) << 2;
        },
        .x => {
            const b = mem.read(at, 4) orelse return null;
            return @bitCast(@as(i64, @bitCast(at + 4)) +% @as(i64, std.mem.readInt(i32, b[0..4], .little)));
        },
    }
}

/// Do the bytes at `addr` match `s` (prefix, then the CRC)?
pub fn matches(mem: Mem, s: *const Sig, addr: u64) bool {
    const b = mem.read(addr, s.size) orelse return false;
    const plen: usize = @min(s.size, PREFIX);
    for (0..plen) |i| {
        if ((s.pmask >> @intCast(i)) & 1 == 0 and b[i] != s.prefix[i]) return false;
    }
    var h = std.hash.Crc32.init();
    var at: usize = 0;
    const zeros: [64]u8 = @splat(0);
    for (s.masks) |m| {
        h.update(b[at..m[0]]);
        var left: usize = m[1];
        while (left > 0) {
            const n = @min(left, zeros.len);
            h.update(zeros[0..n]);
            left -= n;
        }
        at = m[0] + m[1];
    }
    h.update(b[at..]);
    return h.final() == s.crc;
}

// -- matching -----------------------------------------------------------------

pub const How = enum {
    /// Its bytes matched one signature (or several with this one name).
    bytes,
    /// Its bytes matched several names; the calls it makes chose this one.
    bytes_calls,
    /// A named function calls it by this name, and its bytes match this
    /// name's signature (too short to be scanned for alone).
    callgraph_bytes,
    /// A named function calls it by this name; no signature confirms it.
    callgraph,
};

pub const Found = struct {
    addr: u64,
    /// Null when only the call graph named it.
    size: ?u32,
    name: []const u8,
    lib: ?[]const u8,
    how: How,
    strong: u32,
    isa: Isa,
    /// The caller that named it (`callgraph*`).
    caller: ?u64 = null,
};

pub const Ambiguous = struct { addr: u64, size: u32, names: []const []const u8 };

pub const Options = struct {
    /// Unmasked bytes a signature needs to be scanned for.
    min_bytes: u32 = 12,
    /// Name callees through matched functions' calls.
    callgraph: bool = true,
};

pub const Result = struct {
    arena: std.heap.ArenaAllocator,
    found: []Found = &.{},
    ambiguous: []Ambiguous = &.{},
    /// Bytes scanned.
    scanned: u64 = 0,
    /// Calls from a named function to an address named otherwise.
    call_conflicts: u32 = 0,

    pub fn deinit(self: *Result) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// The function named at `addr`, if any.
    pub fn at(self: *const Result, addr: u64) ?*const Found {
        var lo: usize = 0;
        var hi: usize = self.found.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (self.found[mid].addr < addr) lo = mid + 1 else hi = mid;
        }
        if (lo < self.found.len and self.found[lo].addr == addr) return &self.found[lo];
        return null;
    }

    /// The function `addr` falls in (one with a size), if any.
    pub fn containing(self: *const Result, addr: u64) ?*const Found {
        var lo: usize = 0;
        var hi: usize = self.found.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (self.found[mid].addr <= addr) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const f = &self.found[lo - 1];
        if (f.size) |s| if (addr < f.addr + s) return f;
        return null;
    }
};

const Cand = struct { addr: u64, sig: u32 };

/// Name the functions in `segs` (an image's loaded segments) by `db`'s
/// signatures for `isas`.
pub fn identify(gpa: Allocator, db: *Db, segs: []const loader.Segment, isas: []const Isa, opts: Options) !Result {
    if (!db.built) try db.build();
    var res = Result{ .arena = .init(gpa) };
    errdefer res.deinit();
    const a = res.arena.allocator();
    const mem = Mem{ .segs = segs };
    const sigs = db.sigs.items;

    // 1. The scan.
    var cands: std.ArrayList(Cand) = .empty;
    defer cands.deinit(gpa);
    for (isas) |isa| {
        const anchors = db.anchors[@intFromEnum(isa)];
        if (anchors == 0) continue;
        const step = isa.alignment();
        for (segs) |seg| {
            if (!seg.executable) continue;
            res.scanned += seg.data.len;
            const d = seg.data;
            var p: usize = @intCast((step - seg.addr % step) % step);
            while (p + 4 <= d.len) : (p += step) {
                var bits = anchors;
                while (bits != 0) {
                    const k: u5 = @intCast(@ctz(bits));
                    bits &= bits - 1;
                    if (p + k + 4 > d.len) continue;
                    const w = std.mem.readInt(u32, d[p + k ..][0..4], .little);
                    const r = db.index.get(Db.key(isa, k, w)) orelse continue;
                    for (db.order[r[0]..r[1]]) |si| {
                        const s = &sigs[si];
                        if (s.strong < opts.min_bytes) continue;
                        if (s.size > d.len - p) continue;
                        if (matches(mem, s, seg.addr + p)) try cands.append(gpa, .{ .addr = seg.addr + p, .sig = si });
                    }
                }
            }
        }
    }

    // 2. Group by address; a group keeps its strongest signatures.
    std.mem.sort(Cand, cands.items, {}, struct {
        fn lt(_: void, x: Cand, y: Cand) bool {
            return x.addr < y.addr or (x.addr == y.addr and x.sig < y.sig);
        }
    }.lt);
    const Group = struct { addr: u64, sigs: []u32, strong: u32, size: u32, chosen: ?u32 = null, names: []const []const u8 = &.{} };
    var groups: std.ArrayList(Group) = .empty;
    {
        var i: usize = 0;
        const c = cands.items;
        while (i < c.len) {
            var j = i;
            var best: u32 = 0;
            while (j < c.len and c[j].addr == c[i].addr) : (j += 1) best = @max(best, sigs[c[j].sig].strong);
            var keep: std.ArrayList(u32) = .empty;
            var size: u32 = 0;
            for (c[i..j]) |x| if (sigs[x.sig].strong == best) {
                try keep.append(a, x.sig);
                size = @max(size, sigs[x.sig].size);
            };
            try groups.append(a, .{ .addr = c[i].addr, .sigs = keep.items, .strong = best, .size = size });
            i = j;
        }
    }
    // Distinct names per group.
    for (groups.items) |*g| {
        var names: std.ArrayList([]const u8) = .empty;
        for (g.sigs) |si| {
            const n = sigs[si].name;
            for (names.items) |x| {
                if (std.mem.eql(u8, x, n)) break;
            } else try names.append(a, n);
        }
        g.names = names.items;
        if (names.items.len == 1) g.chosen = g.sigs[0];
    }

    // 3. Overlaps: the stronger match wins.
    const by_strength = try a.alloc(u32, groups.items.len);
    for (by_strength, 0..) |*x, i| x.* = @intCast(i);
    const G = groups.items;
    std.mem.sort(u32, by_strength, G, struct {
        fn lt(gs: []Group, x: u32, y: u32) bool {
            if (gs[x].strong != gs[y].strong) return gs[x].strong > gs[y].strong;
            return gs[x].addr < gs[y].addr;
        }
    }.lt);
    var taken: std.ArrayList([2]u64) = .empty; // sorted, disjoint [start, end)
    var accepted: std.ArrayList(u32) = .empty;
    for (by_strength) |gi| {
        const g = &G[gi];
        const lo = g.addr;
        const hi = g.addr + g.size;
        var pos: usize = 0;
        while (pos < taken.items.len and taken.items[pos][1] <= lo) : (pos += 1) {}
        if (pos < taken.items.len and taken.items[pos][0] < hi) continue;
        try taken.insert(a, pos, .{ lo, hi });
        try accepted.append(a, gi);
    }

    // 4 and 5, until neither names anything new: ties broken by the calls
    // each candidate makes, then the call graph -- what named functions
    // call, by name (which may name what a tie needs).
    var named: std.AutoHashMapUnmanaged(u64, []const u8) = .empty;
    var by_calls: std.AutoHashMapUnmanaged(u64, void) = .empty;
    var found: std.ArrayList(Found) = .empty; // the call graph's
    const Work = struct { addr: u64, sig: u32 };
    var work: std.ArrayList(Work) = .empty;
    var group_at: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    for (accepted.items) |gi| {
        try group_at.put(a, G[gi].addr, gi);
        if (G[gi].chosen) |si| {
            try named.put(a, G[gi].addr, sigs[si].name);
            try work.append(a, .{ .addr = G[gi].addr, .sig = si });
        }
    }
    var pass: usize = 0;
    while (pass < 8) : (pass += 1) {
        var changed = false;
        for (accepted.items) |gi| {
            const g = &G[gi];
            if (g.chosen != null or named.contains(g.addr)) continue;
            var best: i32 = 0;
            var best_si: ?u32 = null;
            var tie = false;
            for (g.sigs) |si| {
                const s = &sigs[si];
                var score: i32 = 0;
                for (s.refs) |r| {
                    const t = refTarget(mem, r.kind, g.addr + r.off, s.isa.big()) orelse continue;
                    const tn = named.get(if (s.isa == .thumb) t & ~@as(u64, 1) else t) orelse continue;
                    score += if (std.mem.eql(u8, tn, r.name)) 1 else -4;
                }
                if (best_si != null and std.mem.eql(u8, sigs[best_si.?].name, s.name)) continue;
                if (score > best) {
                    best = score;
                    best_si = si;
                    tie = false;
                } else if (score == best and score > 0) tie = true;
            }
            if (best_si != null and !tie) {
                g.chosen = best_si;
                try named.put(a, g.addr, sigs[best_si.?].name);
                try by_calls.put(a, g.addr, {});
                try work.append(a, .{ .addr = g.addr, .sig = best_si.? });
                changed = true;
            }
        }
        if (opts.callgraph) while (work.pop()) |w| {
            const s = &sigs[w.sig];
            for (s.refs) |r| {
                var t = refTarget(mem, r.kind, w.addr + r.off, s.isa.big()) orelse continue;
                if (s.isa == .thumb) t &= ~@as(u64, 1);
                if (!mem.contains(t)) continue;
                if (named.get(t)) |n| {
                    if (!std.mem.eql(u8, n, r.name)) res.call_conflicts += 1;
                    continue;
                }
                // An ambiguous match there: the one of its names called,
                // or nothing.
                if (group_at.get(t)) |gi| {
                    const g = &G[gi];
                    for (g.sigs) |si| if (std.mem.eql(u8, sigs[si].name, r.name)) {
                        g.chosen = si;
                        break;
                    };
                    const si = g.chosen orelse continue;
                    try named.put(a, t, r.name);
                    try by_calls.put(a, t, {});
                    try work.append(a, .{ .addr = t, .sig = si });
                    changed = true;
                    continue;
                }
                // Inside a function already matched: a tail of it, not a
                // function of its own.
                if (inside(taken.items, t)) continue;
                // A signature of that name whose bytes are there.
                var hit: ?u32 = null;
                var cur = db.by_name.get(r.name) orelse NONE;
                while (cur != NONE) : (cur = db.name_next[cur]) {
                    if (sigs[cur].isa == s.isa and matches(mem, &sigs[cur], t)) {
                        hit = cur;
                        break;
                    }
                }
                try named.put(a, t, r.name);
                changed = true;
                if (hit) |h| {
                    try found.append(a, .{ .addr = t, .size = sigs[h].size, .name = r.name, .lib = db.libs.items[sigs[h].lib].text, .how = .callgraph_bytes, .strong = sigs[h].strong, .isa = s.isa, .caller = w.addr });
                    try work.append(a, .{ .addr = t, .sig = h });
                } else {
                    try found.append(a, .{ .addr = t, .size = null, .name = r.name, .lib = null, .how = .callgraph, .strong = 0, .isa = s.isa, .caller = w.addr });
                }
            }
        };
        if (!changed) break;
    }

    var ambiguous: std.ArrayList(Ambiguous) = .empty;
    for (accepted.items) |gi| {
        const g = &G[gi];
        if (g.chosen) |si| {
            const s = &sigs[si];
            try found.append(a, .{
                .addr = g.addr,
                .size = s.size,
                .name = s.name,
                .lib = db.libs.items[s.lib].text,
                .how = if (by_calls.contains(g.addr)) .bytes_calls else .bytes,
                .strong = s.strong,
                .isa = s.isa,
            });
        } else try ambiguous.append(a, .{ .addr = g.addr, .size = g.size, .names = g.names });
    }

    std.mem.sort(Found, found.items, {}, struct {
        fn lt(_: void, x: Found, y: Found) bool {
            return x.addr < y.addr;
        }
    }.lt);
    std.mem.sort(Ambiguous, ambiguous.items, {}, struct {
        fn lt(_: void, x: Ambiguous, y: Ambiguous) bool {
            return x.addr < y.addr;
        }
    }.lt);
    res.found = found.items;
    res.ambiguous = ambiguous.items;
    return res;
}

fn inside(taken: []const [2]u64, addr: u64) bool {
    var lo: usize = 0;
    var hi: usize = taken.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (taken[mid][0] <= addr) lo = mid + 1 else hi = mid;
    }
    return lo > 0 and addr < taken[lo - 1][1] and addr != taken[lo - 1][0];
}

// -- the built-in signatures --------------------------------------------------

/// The signature files compiled in, gzipped (tools/sigs/build_sigs.sh
/// writes them).
pub const builtin = [_]struct { name: []const u8, gz: []const u8 }{
    .{ .name = "thumb.sig.gz", .gz = @embedFile("sigs/thumb.sig.gz") },
    .{ .name = "riscv32.sig.gz", .gz = @embedFile("sigs/riscv32.sig.gz") },
};

/// A signature file's text: gunzipped if it is gzip.
fn sigText(a: Allocator, data: []const u8) ![]const u8 {
    if (data.len >= 2 and data[0] == 0x1f and data[1] == 0x8b) return formats.gunzip(a, data);
    return data;
}

/// The built-in signatures and any `extra` files, ready to match.
pub fn loadDb(gpa: Allocator, io: Io, extra: []const []const u8, builtin_too: bool, err: *Io.Writer) !?Db {
    var db = Db.init(gpa);
    errdefer db.deinit();
    var line: usize = 0;
    if (builtin_too) for (builtin) |b| {
        const text = sigText(db.arena.allocator(), b.gz) catch |e| {
            try err.print("ladybug: built-in signatures {s}: {t}\n", .{ b.name, e });
            db.deinit();
            return null;
        };
        db.load(text, &line) catch |e| {
            try err.print("ladybug: built-in signatures {s}: {t} at line {d}\n", .{ b.name, e, line });
            db.deinit();
            return null;
        };
    };
    for (extra) |path| {
        const raw = Io.Dir.cwd().readFileAlloc(io, path, db.arena.allocator(), .limited(256 << 20)) catch |e| {
            try err.print("ladybug: cannot read signatures '{s}': {t}\n", .{ path, e });
            db.deinit();
            return null;
        };
        const text = sigText(db.arena.allocator(), raw) catch |e| {
            try err.print("ladybug: signatures '{s}': {t}\n", .{ path, e });
            db.deinit();
            return null;
        };
        db.load(text, &line) catch |e| {
            try err.print("ladybug: {s}: {t} at line {d}\n", .{ path, e, line });
            db.deinit();
            return null;
        };
    }
    try db.build();
    return db;
}

// -- the image, as identify and triage open it ---------------------------------

/// A firmware image opened for static analysis: its segments at their
/// addresses, the instruction sets it holds, and how its base was found.
pub const Target = struct {
    image: loader.Image,
    format: loader.Format,
    elf_arch: ?loader.ElfArch,
    isas: []const Isa,
    /// The raw image's base and what chose it; null for an ELF or a
    /// container (their own addresses).
    base: ?u64 = null,
    base_how: []const u8 = "",
    /// A Cortex-M vector table at the image's start (or its first
    /// segment's).
    vector_table: ?u64 = null,

    pub fn deinit(self: *Target) void {
        self.image.deinit();
    }
};

pub const OpenOptions = struct {
    isa: ?Isa = null,
    base: ?u64 = null,
    format: ?loader.Format = null,
};

/// A Cortex-M vector table: an initial SP in RAM and an odd reset vector.
pub fn vectorTable(bytes: []const u8) ?struct { sp: u32, reset: u32 } {
    if (bytes.len < 8) return null;
    const sp = std.mem.readInt(u32, bytes[0..4], .little);
    const reset = std.mem.readInt(u32, bytes[4..8], .little);
    if (sp & 3 != 0 or reset & 1 == 0) return null;
    if (!(sp >= 0x1000_0000 and sp < 0x4000_0000)) return null;
    return .{ .sp = sp, .reset = reset };
}

/// Where a raw Cortex-M image's flash usually is (scaffold's list).
pub const cortex_m_regions = [_]basefind.Region{
    .{ .base = 0x0800_0000, .size = 0x0100_0000, .ram = false, .load = true },
    .{ .base = 0x0000_0000, .size = 0x0100_0000, .ram = false },
    .{ .base = 0x1000_0000, .size = 0x0100_0000, .ram = false },
    .{ .base = 0x0040_0000, .size = 0x0040_0000, .ram = false },
    .{ .base = 0x2000_0000, .size = 0x0100_0000, .ram = true },
};

pub fn isasOfElf(ea: loader.ElfArch, entry: u64, first: []const u8) []const Isa {
    return switch (ea) {
        .arm => if (entry & 1 == 1 or vectorTable(first) != null) &.{.thumb} else &.{ .arm, .thumb },
        .aarch64 => &.{.aarch64},
        .mips => &.{.mips},
        .mipsel => &.{.mipsel},
        .riscv32 => &.{.riscv32},
        .riscv64 => &.{.riscv64},
        .xtensa => &.{.xtensa},
        .x86 => &.{.x86_64},
    };
}

fn isaSlice(i: Isa) []const Isa {
    return switch (i) {
        inline else => |t| &[_]Isa{t},
    };
}

/// Open `path`: an ELF or container at its own addresses; a raw image at
/// `opts.base`, or where M17's base finder puts it (a Cortex-M one, found
/// by its vector table, unless `opts.isa` says otherwise). The text of a
/// refusal goes to `err`; null then.
pub fn open(gpa: Allocator, io: Io, path: []const u8, opts: OpenOptions, err: *Io.Writer) !?Target {
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(loader.MAX_IMAGE_BYTES)) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ path, e });
        return null;
    };
    var owned = true;
    defer if (owned) gpa.free(bytes);
    const fmt = opts.format orelse formats.detect(bytes);
    if (fmt != .flat) {
        const ea = if (fmt == .elf32 or fmt == .elf64) loader.elfArchOf(bytes) else null;
        var d = formats.Diagnostic{};
        const img = loader.parseOwnedWith(gpa, bytes, .{ .format = fmt, .diag = &d, .arch = if (opts.isa) |i| elfArchFor(i) else null }) catch |e| {
            try err.print("ladybug: '{s}' is not a usable {s}: {t}\n", .{ path, fmt.name(), e });
            return null;
        };
        owned = false;
        const first = if (img.segments.len > 0) img.segments[0].data else &.{};
        var t = Target{ .image = img, .format = fmt, .elf_arch = ea, .isas = &.{} };
        if (opts.isa) |i| {
            t.isas = isaSlice(i);
        } else if (ea) |e| {
            t.isas = isasOfElf(e, img.entry, first);
        } else if (vectorTable(first) != null) {
            t.isas = &.{.thumb};
        } else {
            try err.print("ladybug: cannot tell what '{s}' runs on; give --arch\n", .{path});
            t.deinit();
            return null;
        }
        if (img.segments.len > 0) if (vectorTable(first) != null and (t.isas[0] == .thumb)) {
            t.vector_table = img.segments[0].addr;
        };
        return t;
    }
    // A raw image.
    const isa: Isa = opts.isa orelse if (vectorTable(bytes) != null) .thumb else {
        try err.print("ladybug: '{s}' is a raw image with no Cortex-M vector table: give --arch (and --base)\n", .{path});
        return null;
    };
    var base: u64 = 0;
    var how: []const u8 = "--base";
    if (opts.base) |b| {
        base = b;
    } else {
        const ba: basefind.Arch = switch (isa) {
            .thumb => .thumb,
            .arm => .arm,
            .aarch64 => .a64,
            .mips => .mips_be,
            .mipsel => .mips_le,
            .riscv32, .riscv64 => .riscv32,
            else => .any,
        };
        const r = try basefind.find(gpa, bytes, ba, if (isa == .thumb) &cortex_m_regions else &.{});
        if (r.base) |b| {
            base = b;
            how = "the base finder";
        } else {
            const t = r.top();
            base = if (t.len > 0) t[0].base else 0;
            how = "the base finder's best guess (no clear winner: give --base)";
        }
    }
    const img = try loader.parseOwnedWith(gpa, bytes, .{ .format = .flat, .base = base });
    owned = false;
    return .{
        .image = img,
        .format = .flat,
        .elf_arch = null,
        .isas = isaSlice(isa),
        .base = base,
        .base_how = how,
        .vector_table = if (isa == .thumb and vectorTable(bytes) != null) base else null,
    };
}

fn elfArchFor(i: Isa) ?loader.ElfArch {
    return switch (i) {
        .thumb, .arm => .arm,
        .aarch64 => .aarch64,
        .mips => .mips,
        .mipsel => .mipsel,
        .riscv32 => .riscv32,
        .riscv64 => .riscv64,
        .xtensa => .xtensa,
        .x86, .x86_64 => .x86,
    };
}

// -- the command --------------------------------------------------------------

const usage =
    \\usage: ladybug identify IMAGE [--arch ISA] [--base ADDR] [--format F]
    \\                        [--sigs FILE]... [--no-builtin] [--min-bytes N]
    \\                        [--no-callgraph] [--json]
    \\
    \\  Name the library functions of a stripped image from signatures
    \\  (masked bytes, a CRC and the calls each makes) of the HAL, RTOS and
    \\  libc objects tools/sigs/ builds -- newlib, libgcc, STM32 HAL,
    \\  ESP-IDF and its FreeRTOS -- compiled in; --sigs adds a file of your
    \\  own (tools/sigs/gen_sigs.py). The image's own symbols are not used.
    \\
    \\  --arch ISA     thumb, arm, riscv32, ... (default: from the ELF, or a
    \\                 raw image's Cortex-M vector table)
    \\  --base ADDR    where a raw image goes (default: the base finder)
    \\  --min-bytes N  unmasked bytes a signature needs to be scanned for
    \\                 (default 12); shorter ones are named by the call graph
    \\
;

fn usageError(err: *Io.Writer, what: []const u8) !u8 {
    try err.print("ladybug identify: {s}\n\n{s}", .{ what, usage });
    return 2;
}

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var path: []const u8 = "";
    var oo = OpenOptions{};
    var opts = Options{};
    var json = false;
    var builtin_too = true;
    var extra: std.ArrayList([]const u8) = .empty;
    defer extra.deinit(gpa);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const needs = std.mem.eql(u8, a, "--arch") or std.mem.eql(u8, a, "--base") or std.mem.eql(u8, a, "--sigs") or
            std.mem.eql(u8, a, "--min-bytes") or std.mem.eql(u8, a, "--format");
        if (needs) {
            i += 1;
            if (i == args.len) return usageError(err, "option needs a value");
            const v = args[i];
            if (std.mem.eql(u8, a, "--arch")) {
                oo.isa = Isa.parse(v) orelse return usageError(err, "unknown --arch");
            } else if (std.mem.eql(u8, a, "--base")) {
                oo.base = std.fmt.parseInt(u64, v, 0) catch return usageError(err, "bad --base");
            } else if (std.mem.eql(u8, a, "--sigs")) {
                try extra.append(gpa, v);
            } else if (std.mem.eql(u8, a, "--min-bytes")) {
                opts.min_bytes = std.fmt.parseInt(u32, v, 0) catch return usageError(err, "bad --min-bytes");
            } else {
                oo.format = loader.Format.parse(v) orelse return usageError(err, "unknown --format");
            }
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, a, "--no-builtin")) {
            builtin_too = false;
        } else if (std.mem.eql(u8, a, "--no-callgraph")) {
            opts.callgraph = false;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try out.writeAll(usage);
            return 0;
        } else if (a.len > 1 and a[0] == '-') {
            return usageError(err, "unknown option");
        } else {
            if (path.len > 0) return usageError(err, "more than one image given");
            path = a;
        }
    }
    if (path.len == 0) return usageError(err, "no image given");

    var target = (try open(gpa, io, path, oo, err)) orelse return failJson(out, json, 3, "cannot open the image");
    defer target.deinit();
    var db = (try loadDb(gpa, io, extra.items, builtin_too, err)) orelse return failJson(out, json, 3, "cannot load the signatures");
    defer db.deinit();
    var res = try identify(gpa, &db, target.image.segments, target.isas, opts);
    defer res.deinit();

    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try writeJson(&jw, path, &target, &db, &res, opts);
        try out.writeByte('\n');
        return 0;
    }
    try out.print("{s}: {s}", .{ path, target.format.name() });
    for (target.isas) |x| try out.print(" {t}", .{x});
    if (target.base) |b| try out.print(", base 0x{x:0>8} ({s})", .{ b, target.base_how });
    try out.print("; {d} signatures\n", .{sigCount(&db, target.isas)});
    for (res.found) |f| {
        try out.print("0x{x:0>8}  {s}", .{ f.addr, f.name });
        if (f.lib) |l| try out.print("  [{s}]", .{l});
        try out.print("  ({t})\n", .{f.how});
    }
    for (res.ambiguous) |x| {
        try out.print("0x{x:0>8}  one of", .{x.addr});
        for (x.names) |n| try out.print(" {s}", .{n});
        try out.writeAll("\n");
    }
    try out.print("{d} named, {d} ambiguous\n", .{ res.found.len, res.ambiguous.len });
    return 0;
}

fn sigCount(db: *const Db, isas: []const Isa) usize {
    var n: usize = 0;
    for (isas) |x| n += db.count(x);
    return n;
}

fn failJson(out: *Io.Writer, json: bool, code: u8, what: []const u8) !u8 {
    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("exit_code");
        try jw.write(code);
        try jw.objectField("error");
        try jw.write(what);
        try jw.endObject();
        try out.writeByte('\n');
    }
    return code;
}

/// `ladybug.identify/1` (docs/json.md).
pub fn writeJson(jw: *std.json.Stringify, path: []const u8, t: *const Target, db: *const Db, res: *const Result, opts: Options) !void {
    try jw.beginObject();
    try jw.objectField("schema");
    try jw.write(schema);
    try jw.objectField("exit_code");
    try jw.write(0);
    try jw.objectField("image");
    try jw.write(path);
    try jw.objectField("format");
    try jw.write(t.format.name());
    try jw.objectField("isa");
    try jw.beginArray();
    for (t.isas) |x| try jw.write(@tagName(x));
    try jw.endArray();
    try jw.objectField("base");
    try agent_json.hexOpt(jw, t.base);
    try jw.objectField("min_bytes");
    try jw.write(opts.min_bytes);
    try jw.objectField("signatures");
    try jw.write(sigCount(db, t.isas));
    try jw.objectField("libraries");
    try jw.beginArray();
    for (db.libs.items) |l| {
        if (std.mem.indexOfScalar(Isa, t.isas, l.isa) == null) continue;
        var n: usize = 0;
        for (res.found) |f| {
            if (f.lib) |fl| if (fl.ptr == l.text.ptr) {
                n += 1;
            };
        }
        try jw.beginObject();
        try jw.objectField("lib");
        try jw.write(l.text);
        try jw.objectField("isa");
        try jw.write(@tagName(l.isa));
        try jw.objectField("signatures");
        try jw.write(l.count);
        try jw.objectField("named");
        try jw.write(n);
        try jw.endObject();
    }
    try jw.endArray();
    try jw.objectField("functions");
    try jw.beginArray();
    for (res.found) |f| {
        try jw.beginObject();
        try jw.objectField("address");
        try agent_json.hex(jw, f.addr);
        try jw.objectField("name");
        try jw.write(f.name);
        try jw.objectField("size");
        try jw.write(f.size);
        try jw.objectField("lib");
        try jw.write(f.lib);
        try jw.objectField("how");
        try jw.write(@tagName(f.how));
        try jw.objectField("strong");
        try jw.write(f.strong);
        const al = db.aliasesOf(f.name);
        if (al.len > 0) {
            try jw.objectField("aliases");
            try jw.beginArray();
            for (al) |x| try jw.write(x);
            try jw.endArray();
        }
        if (f.caller) |c| {
            try jw.objectField("caller");
            try agent_json.hex(jw, c);
        }
        try jw.endObject();
    }
    try jw.endArray();
    try jw.objectField("ambiguous");
    try jw.beginArray();
    for (res.ambiguous) |x| {
        try jw.beginObject();
        try jw.objectField("address");
        try agent_json.hex(jw, x.addr);
        try jw.objectField("size");
        try jw.write(x.size);
        try jw.objectField("names");
        try jw.beginArray();
        for (x.names) |n| try jw.write(n);
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
    try jw.objectField("counts");
    try jw.beginObject();
    inline for (@typeInfo(How).@"enum".fields) |fld| {
        var n: usize = 0;
        for (res.found) |f| {
            if (f.how == @field(How, fld.name)) n += 1;
        }
        try jw.objectField(fld.name);
        try jw.write(n);
    }
    try jw.objectField("ambiguous");
    try jw.write(res.ambiguous.len);
    try jw.objectField("call_conflicts");
    try jw.write(res.call_conflicts);
    try jw.endObject();
    try jw.objectField("scanned");
    try jw.write(res.scanned);
    try jw.objectField("error");
    try jw.write(null);
    try jw.endObject();
}

/// The function names in `ladybug identify --json` or `ladybug triage
/// --json` output (identify's, and the device map's walked functions), as
/// symbols: what `emu --names` adds to a stripped image's.
pub fn namesFromJson(a: Allocator, io: Io, path: []const u8) ![]loader.Image.Symbol {
    const text = try Io.Dir.cwd().readFileAlloc(io, path, a, .limited(256 << 20));
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{});
    if (v != .object) return error.NotIdentifyJson;
    const sch = v.object.get("schema") orelse return error.NotIdentifyJson;
    if (sch != .string or !(std.mem.startsWith(u8, sch.string, "ladybug.identify/") or std.mem.startsWith(u8, sch.string, "ladybug.triage/"))) return error.NotIdentifyJson;
    var out: std.ArrayList(loader.Image.Symbol) = .empty;
    var lists: [2]?std.json.Value = .{ v.object.get("functions"), null };
    if (v.object.get("identify")) |idv| if (idv == .object) {
        lists[0] = idv.object.get("functions");
    };
    if (v.object.get("device_map")) |dm| if (dm == .object) {
        lists[1] = dm.object.get("functions");
    };
    for (lists) |lo| {
        const l = lo orelse continue;
        if (l != .array) continue;
        for (l.array.items) |f| {
            if (f != .object) continue;
            const name = f.object.get("name") orelse continue;
            const addr = f.object.get("address") orelse continue;
            if (name != .string or addr != .string) continue;
            const at = std.fmt.parseInt(u64, addr.string, 0) catch continue;
            const size: u64 = if (f.object.get("size")) |s| (if (s == .integer and s.integer > 0) @intCast(s.integer) else 0) else 0;
            try out.append(a, .{ .name = name.string, .addr = at, .size = size });
        }
    }
    return out.items;
}

// -- tests --------------------------------------------------------------------

const testing = std.testing;

/// A signature line for `body` with `masked` runs, as gen_sigs.py writes it.
fn sigLine(a: Allocator, name: []const u8, body: []const u8, masked: []const [2]u32, refs: []const u8) ![]u8 {
    var z = try a.dupe(u8, body);
    defer a.free(z);
    var m = try a.alloc(bool, body.len);
    defer a.free(m);
    @memset(m, false);
    for (masked) |r| for (r[0]..r[0] + r[1]) |i| {
        z[i] = 0;
        m[i] = true;
    };
    var w: Io.Writer.Allocating = .init(a);
    defer w.deinit();
    try w.writer.print("{s} {x} {x:0>8} ", .{ name, body.len, std.hash.Crc32.hash(z) });
    for (0..@min(body.len, PREFIX)) |i| {
        if (m[i]) try w.writer.writeAll("..") else try w.writer.print("{x:0>2}", .{body[i]});
    }
    try w.writer.writeAll(" ");
    if (masked.len == 0) try w.writer.writeAll("-");
    for (masked, 0..) |r, i| try w.writer.print("{s}{x}+{x}", .{ if (i > 0) "," else "", r[0], r[1] });
    try w.writer.print(" {s}", .{refs});
    return w.toOwnedSlice();
}

test "overlapping mask runs count their bytes once, not a panic (M32 BUG-3)" {
    var db = Db.init(testing.allocator);
    defer db.deinit();
    var line: usize = 0;
    // A 8-byte function with runs 0+8, 0+8 and 2+4: before, strong went
    // 8 - 8 - 8 and underflowed.
    try db.load(
        \\@arch thumb
        \\@lib l
        \\f 8 00000000 0102030405060708 0+8,0+8,2+4 -
        \\g 10 00000000 000102030405060708090a0b0c0d0e0f 6+2,0+4,3+2 -
    , &line);
    try testing.expectEqual(@as(u32, 0), db.sigs.items[0].strong);
    // g: bytes 0..5 and 6..8 masked: 16 - 7.
    try testing.expectEqual(@as(u32, 16 - 7), db.sigs.items[1].strong);
}

test "mutated signature files: an error or a database, never a panic" {
    const good =
        \\@arch thumb
        \\@lib newlib-nano 4.4.0 test
        \\printf 24 44f1c688 0fb407b5064904ab086853f8042b81680193........03b05df804eb04b07047 12+4,20+4 12:t:_vfprintf_r
        \\*local 8 00000000 ....00bf00bf7047 0+2 -
        \\
    ;
    const a = testing.allocator;
    const copy = try a.dupe(u8, good);
    defer a.free(copy);
    var prng = std.Random.DefaultPrng.init(0x1de);
    const rand = prng.random();
    for (0..500) |_| {
        @memcpy(copy, good);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| copy[rand.uintLessThan(usize, copy.len)] = "0123456789abcdef+,:. f"[rand.uintLessThan(usize, 22)];
        var db = Db.init(a);
        defer db.deinit();
        var line: usize = 0;
        db.load(copy, &line) catch continue;
        db.build() catch {};
    }
}

test "a signature line parses: prefix, masks, refs, anchor" {
    var db = Db.init(testing.allocator);
    defer db.deinit();
    var line: usize = 0;
    try db.load(
        \\# a comment
        \\@arch thumb
        \\@lib newlib-nano 4.4.0 test
        \\printf 24 44f1c688 0fb407b5064904ab086853f8042b81680193........03b05df804eb04b07047 12+4,20+4 12:t:_vfprintf_r
        \\*local 8 00000000 ....00bf00bf7047 0+2 -
    , &line);
    try testing.expectEqual(@as(usize, 2), db.sigs.items.len);
    const p = db.sigs.items[0];
    try testing.expectEqualStrings("printf", p.name);
    try testing.expectEqual(@as(u32, 0x24), p.size);
    try testing.expectEqual(@as(u32, 0x24 - 8), p.strong);
    try testing.expectEqual(@as(u32, 0xf << 0x12), p.pmask);
    try testing.expectEqual(@as(usize, 1), p.refs.len);
    try testing.expectEqual(RefKind.t, p.refs[0].kind);
    try testing.expectEqual(@as(?u8, 0), p.anchor);
    try testing.expect(db.sigs.items[1].local);
    try db.load("@arch thumb\n@lib l\n@alias HAL_DBGMCU_EnableDBGSleepMode HAL_EnableDBGSleepMode\n", &line);
    try testing.expectEqualStrings("HAL_EnableDBGSleepMode", db.aliasesOf("HAL_DBGMCU_EnableDBGSleepMode")[0]);
    try testing.expectEqual(@as(?u8, 2), db.sigs.items[1].anchor);
    try testing.expectError(error.BadSignature, db.load("@arch thumb\n@lib x\nf 4 0 0102 - -\n", &line));
    try testing.expectEqual(@as(usize, 3), line);
}

test "Thumb BL, RISC-V JAL, AUIPC+JALR and C.J targets" {
    // bl +0x100 at 0x1000: target 0x1104.
    const bl = [_]u8{ 0x00, 0xf0, 0x80, 0xf8 };
    const segs = [_]loader.Segment{.{ .addr = 0x1000, .data = &bl }};
    try testing.expectEqual(@as(?u64, 0x1104), refTarget(.{ .segs = &segs }, .t, 0x1000, false));
    // jal ra, -16 at 0x2000.
    var jal: [4]u8 = undefined;
    std.mem.writeInt(u32, &jal, 0xff1ff0ef, .little);
    const s2 = [_]loader.Segment{.{ .addr = 0x2000, .data = &jal }};
    try testing.expectEqual(@as(?u64, 0x1ff0), refTarget(.{ .segs = &s2 }, .j, 0x2000, false));
    // auipc ra, 0x1; jalr ra, -4(ra) at 0x3000: 0x3ffc.
    var pair: [8]u8 = undefined;
    std.mem.writeInt(u32, pair[0..4], 0x00001097, .little);
    std.mem.writeInt(u32, pair[4..8], 0xffc080e7, .little);
    const s3 = [_]loader.Segment{.{ .addr = 0x3000, .data = &pair }};
    try testing.expectEqual(@as(?u64, 0x3ffc), refTarget(.{ .segs = &s3 }, .c, 0x3000, false));
    // c.j +8 at 0x4000 (0xa021).
    const cj = [_]u8{ 0x21, 0xa0 };
    const s4 = [_]loader.Segment{.{ .addr = 0x4000, .data = &cj }};
    try testing.expectEqual(@as(?u64, 0x4008), refTarget(.{ .segs = &s4 }, .cj, 0x4000, false));
    // Not a BL.
    const nop = [_]u8{ 0x00, 0xbf, 0x00, 0xbf };
    const s5 = [_]loader.Segment{.{ .addr = 0, .data = &nop }};
    try testing.expectEqual(@as(?u64, null), refTarget(.{ .segs = &s5 }, .t, 0, false));
}

test "identify: a masked match, a tie broken by calls, a callee named by the call graph" {
    const a = testing.allocator;
    // The image: `caller` at 0x100 calls `leaf` at 0x140 with a BL; `twin_a`
    // and `twin_b` have the same bytes but call different functions.
    var img: [0x200]u8 = @splat(0);
    const caller = [_]u8{ 0x2d, 0xe9, 0xf0, 0x41, 0x04, 0x46, 0x0d, 0x46, 0x16, 0x46, 0x1f, 0x46, 0x20, 0x46, 0x29, 0x46 } ++ [_]u8{ 0, 0, 0, 0 } ++ [_]u8{ 0xbd, 0xe8, 0xf0, 0x81, 0x11, 0x22, 0x33, 0x44 };
    @memcpy(img[0x100..][0..caller.len], &caller);
    // bl at 0x110 -> 0x140: offset 0x140 - 0x114 = 0x2c.
    @memcpy(img[0x110..][0..4], &[_]u8{ 0x00, 0xf0, 0x16, 0xf8 });
    const leaf = [_]u8{ 0x00, 0x20, 0x70, 0x47 };
    @memcpy(img[0x140..][0..4], &leaf);
    const twin = [_]u8{ 0x10, 0xb5, 0x01, 0x30, 0x02, 0x31, 0x03, 0x32, 0x04, 0x33, 0x05, 0x34, 0x06, 0x35, 0x07, 0x36, 0, 0, 0, 0, 0x10, 0xbd, 0x00, 0xbf };
    @memcpy(img[0x180..][0..twin.len], &twin);
    // its bl at 0x190 -> 0x140 (leaf): 0x140 - 0x194 = -0x54.
    @memcpy(img[0x190..][0..4], &[_]u8{ 0xff, 0xf7, 0xd6, 0xff });
    try testing.expectEqual(@as(?u64, 0x140), refTarget(.{ .segs = &.{.{ .addr = 0, .data = &img }} }, .t, 0x110, false));
    try testing.expectEqual(@as(?u64, 0x140), refTarget(.{ .segs = &.{.{ .addr = 0, .data = &img }} }, .t, 0x190, false));

    var text: Io.Writer.Allocating = .init(a);
    defer text.deinit();
    try text.writer.writeAll("@arch thumb\n@lib test 1\n");
    const l1 = try sigLine(a, "caller", &caller, &.{.{ 0x10, 4 }}, "10:t:leaf");
    defer a.free(l1);
    const l2 = try sigLine(a, "leaf", &leaf, &.{}, "-");
    defer a.free(l2);
    const l3 = try sigLine(a, "twin_a", &twin, &.{.{ 0x10, 4 }}, "10:t:leaf");
    defer a.free(l3);
    const l4 = try sigLine(a, "twin_b", &twin, &.{.{ 0x10, 4 }}, "10:t:other");
    defer a.free(l4);
    try text.writer.print("{s}\n{s}\n{s}\n{s}\n", .{ l1, l2, l3, l4 });

    var db = Db.init(a);
    defer db.deinit();
    var line: usize = 0;
    try db.load(text.written(), &line);
    const segs = [_]loader.Segment{.{ .addr = 0x0800_0000, .data = &img }};
    // At 0x08000000 the BLs still reach the same relative targets.
    var res = try identify(a, &db, &segs, &.{.thumb}, .{ .min_bytes = 12 });
    defer res.deinit();
    try testing.expectEqual(@as(usize, 3), res.found.len);
    try testing.expectEqualStrings("caller", res.at(0x0800_0100).?.name);
    try testing.expectEqual(How.bytes, res.at(0x0800_0100).?.how);
    try testing.expectEqualStrings("leaf", res.at(0x0800_0140).?.name);
    try testing.expectEqual(How.callgraph_bytes, res.at(0x0800_0140).?.how);
    try testing.expectEqualStrings("twin_a", res.at(0x0800_0180).?.name);
    try testing.expectEqual(How.bytes_calls, res.at(0x0800_0180).?.how);
    try testing.expectEqual(@as(usize, 0), res.ambiguous.len);
    try testing.expectEqualStrings("caller", res.containing(0x0800_0105).?.name);

    // Without the call graph, the twins stay ambiguous only until leaf is
    // named -- and it is not: they are reported as one of two.
    var res2 = try identify(a, &db, &segs, &.{.thumb}, .{ .min_bytes = 12, .callgraph = false });
    defer res2.deinit();
    try testing.expectEqual(@as(usize, 1), res2.found.len);
    try testing.expectEqual(@as(usize, 1), res2.ambiguous.len);
}

test "the built-in signatures parse" {
    var db = Db.init(testing.allocator);
    defer db.deinit();
    var line: usize = 0;
    for (builtin) |b| try db.load(try sigText(db.arena.allocator(), b.gz), &line);
    try db.build();
    try testing.expect(db.sigs.items.len > 0);
}
