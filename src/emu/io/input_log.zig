//! Console input record and replay (`emu --record-input`, `--replay-input`).
//!
//! A run is deterministic except for what comes from outside, and the one
//! thing that does is console input from a live source (`--console-in -`):
//! which bytes are waiting when a UART asks depends on when the user typed
//! them. So the console stream keeps a timeline of when each byte became
//! visible to the guest -- the machine clock (`icount`, what the device
//! asking sees) of the first query that found it -- and the guest only ever
//! sees what the timeline says had arrived by the time it asks. Recording
//! writes the timeline to a file; replay reads it back and answers every
//! `console_read` and `console_pending` from it, never touching the
//! terminal. Whether a byte is waiting, and which byte a read returns,
//! follow from the arrivals and the guest's own reads, so what the log
//! holds is the arrivals alone.
//!
//! Several queries can come at the same clock (a status poll and the read
//! after it, inside one instruction or one block): a query's key is its
//! clock and its place among the queries at that clock (`Key`), so a byte
//! that arrived between two of them arrives between them on replay too.
//!
//! A live source without a log keeps the same timeline in memory, so the
//! debugger's reverse execution, which replays from keyframes, feeds the
//! guest its input at the times it first came instead of all at once.
//!
//! The file, little-endian:
//!
//!   header   magic "LBINPUT\0", u16 version, u16 kind (0: console bytes,
//!            1: Ethernet frames, 2: CAN frames, a linked set's -- see
//!            below),
//!            [32] SHA-256 of the machine file, [32] of the image (as a
//!            snapshot's provenance has them), u64 instructions retired
//!            when the recording began (0 from power-on; a snapshot's
//!            count when recording from one)
//!   records  'A' u64 clock, u32 ord, u32 n, n bytes   -- bytes arrived
//!            'E' u64 clock, u32 ord                    -- the recording ended
//!            'S' u64 set time (ns), u32 why            -- a linked set ended
//!            each followed by a CRC-32 of the record from its tag on
//!
//! 'S' is a link log's last record (PLAN.md M33 FT-12, src/core/linkset.zig):
//! the set time of the boundary the set ended at, in ns, not a member's
//! clock, and why -- 0 its stop rule held, 1 `--max-time` -- so a member
//! replayed alone stops where the set stopped. Nothing else reads it (`emu
//! --replay-input` replays the arrivals and ignores it).
//!
//! A log of kind 1 is an Ethernet link end's (FT-12 stage 3): each 'A'
//! record is one whole frame, its key the receiver's tick of arrival and
//! its place among the frames at that tick, in the order the port gives
//! them. Only `ladybug link --replay-member` replays it; `emu
//! --replay-input` refuses it (its records are no console's bytes). A log
//! of kind 2 is a CAN link end's, the same with 16-byte CAN frames
//! (src/emu/io/candev.zig): the frames it received and its own frames'
//! confirmations.
//!
//! Records are in key order and written whole as they happen, so a log of a
//! recording that was killed is complete up to its last record. 'E' is
//! written when the live source closes (EOF) after the guest has read
//! everything: the recording run stops there, and a replay stops at the
//! same query.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const InputStream = @import("../space.zig").InputStream;

pub const magic = "LBINPUT\x00";
pub const version: u16 = 1;
pub const header_len = 8 + 2 + 2 + 32 + 32 + 8;

/// What a log's records are (the header's kind).
pub const Kind = enum(u16) {
    /// Console input: bytes.
    console = 0,
    /// An Ethernet link end's arrivals: a frame a record.
    frames = 1,
    /// A CAN link end's arrivals: a 16-byte frame a record.
    can = 2,
    _,
};

/// When a query happened: the machine clock, and how many queries came
/// before it at that clock.
pub const Key = struct {
    at: u64,
    ord: u32,

    pub fn order(a: Key, b: Key) std.math.Order {
        if (a.at != b.at) return std.math.order(a.at, b.at);
        return std.math.order(a.ord, b.ord);
    }
};

/// Bytes up to `end` (of the stream's data) were there from `key` on.
pub const Arrival = struct { key: Key, end: usize };

/// Where a linked set ended (a link log's 'S' record): the set time of its
/// last boundary, in ns, and why (0: its stop rule, 1: a time limit).
pub const SetEnd = struct { ns: u64, why: u32 };

/// What a log was recorded on.
pub const Identity = struct {
    machine: [32]u8,
    image: [32]u8,
};

/// Why a log was refused, as one line for the user.
pub const Diagnostic = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var w = Io.Writer.fixed(&self.buf);
        w.print(fmt, args) catch {};
        self.len = w.buffered().len;
    }
};

// -- the file ----------------------------------------------------------------

/// A log, read whole. Owns `data` and `arrivals`.
pub const Log = struct {
    id: Identity,
    start: u64,
    /// Every byte that arrived, in order.
    data: []u8,
    arrivals: []Arrival,
    /// Where the recording ended, if it ended cleanly.
    end: ?Key,
    /// A link log's: where and why the linked set ended ('S').
    set_end: ?SetEnd = null,
    kind: Kind = .console,

    pub fn deinit(self: *Log, gpa: Allocator) void {
        gpa.free(self.data);
        gpa.free(self.arrivals);
    }

    /// Null if the log was recorded on this machine and image; else why
    /// not (in `diag`).
    pub fn check(self: *const Log, id: Identity, diag: *Diagnostic) ?[]const u8 {
        if (!std.mem.eql(u8, &self.id.machine, &id.machine)) {
            diag.set("it was recorded on another machine file", .{});
        } else if (!std.mem.eql(u8, &self.id.image, &id.image)) {
            diag.set("it was recorded with another image", .{});
        } else return null;
        return diag.message();
    }
};

pub const ParseError = error{ NotAnInputLog, UnsupportedVersion, Truncated, Corrupt } || Allocator.Error;

/// Parse a log file; `diag` says what was wrong, and where. Nothing borrows
/// `bytes` afterwards.
pub fn parse(gpa: Allocator, bytes: []const u8, diag: *Diagnostic) ParseError!Log {
    if (bytes.len < 8 or !std.mem.eql(u8, bytes[0..8], magic)) {
        diag.set("not a ladybug input log (no LBINPUT header)", .{});
        return error.NotAnInputLog;
    }
    if (bytes.len < header_len) {
        diag.set("truncated: the header needs {d} bytes, the file has {d}", .{ header_len, bytes.len });
        return error.Truncated;
    }
    const v = std.mem.readInt(u16, bytes[8..10], .little);
    if (v != version) {
        diag.set("input log version {d}; this ladybug reads version {d}", .{ v, version });
        return error.UnsupportedVersion;
    }
    var log: Log = .{ .id = undefined, .start = std.mem.readInt(u64, bytes[76..84], .little), .data = &.{}, .arrivals = &.{}, .end = null, .kind = @enumFromInt(std.mem.readInt(u16, bytes[10..12], .little)) };
    @memcpy(&log.id.machine, bytes[12..44]);
    @memcpy(&log.id.image, bytes[44..76]);

    var data: std.ArrayList(u8) = .empty;
    errdefer data.deinit(gpa);
    var arrivals: std.ArrayList(Arrival) = .empty;
    errdefer arrivals.deinit(gpa);
    var at: usize = header_len;
    var n: usize = 0;
    var last: ?Key = null;
    while (at < bytes.len) : (n += 1) {
        const rest = bytes[at..];
        const tag = rest[0];
        const fixed: usize = switch (tag) {
            'A' => 1 + 8 + 4 + 4,
            'E', 'S' => 1 + 8 + 4,
            else => {
                diag.set("corrupt: record {d} at byte {d} has an unknown tag 0x{x:0>2}", .{ n, at, tag });
                return error.Corrupt;
            },
        };
        if (log.end != null or log.set_end != null) {
            diag.set("corrupt: record {d} at byte {d} follows the end record", .{ n, at });
            return error.Corrupt;
        }
        if (rest.len < fixed + 4) {
            diag.set("truncated at byte {d}: record {d} is cut short", .{ bytes.len, n });
            return error.Truncated;
        }
        const key: Key = .{ .at = std.mem.readInt(u64, rest[1..9], .little), .ord = std.mem.readInt(u32, rest[9..13], .little) };
        const len: usize = if (tag == 'A') std.mem.readInt(u32, rest[13..17], .little) else 0;
        if (rest.len - fixed - 4 < len) {
            diag.set("truncated at byte {d}: record {d} is cut short", .{ bytes.len, n });
            return error.Truncated;
        }
        const body = rest[0 .. fixed + len];
        if (std.hash.Crc32.hash(body) != std.mem.readInt(u32, rest[fixed + len ..][0..4], .little)) {
            diag.set("corrupt: record {d} at byte {d} fails its checksum", .{ n, at });
            return error.Corrupt;
        }
        // The set's end: in set time, not the clock the keys are in.
        if (tag == 'S') {
            log.set_end = .{ .ns = key.at, .why = key.ord };
            at += fixed + 4;
            continue;
        }
        if (last) |l| if (key.order(l) == .lt) {
            diag.set("corrupt: record {d} at byte {d} is out of order (clock {d} after {d})", .{ n, at, key.at, l.at });
            return error.Corrupt;
        };
        last = key;
        if (tag == 'A') {
            try data.appendSlice(gpa, body[fixed..]);
            try arrivals.append(gpa, .{ .key = key, .end = data.items.len });
        } else log.end = key;
        at += fixed + len + 4;
    }
    log.data = try data.toOwnedSlice(gpa);
    log.arrivals = arrivals.toOwnedSlice(gpa) catch |e| {
        gpa.free(log.data);
        return e;
    };
    return log;
}

pub fn writeHeader(w: *Io.Writer, id: Identity, start: u64) Io.Writer.Error!void {
    return writeHeaderOf(w, .console, id, start);
}

pub fn writeHeaderOf(w: *Io.Writer, kind: Kind, id: Identity, start: u64) Io.Writer.Error!void {
    try w.writeAll(magic);
    try w.writeInt(u16, version, .little);
    try w.writeInt(u16, @intFromEnum(kind), .little);
    try w.writeAll(&id.machine);
    try w.writeAll(&id.image);
    try w.writeInt(u64, start, .little);
}

/// A link log's last record: where and why the set ended ('S').
pub fn writeSetEnd(w: *Io.Writer, e: SetEnd) Io.Writer.Error!void {
    try writeRecord(w, 'S', .{ .at = e.ns, .ord = e.why }, null);
}

pub fn writeRecord(w: *Io.Writer, tag: u8, key: Key, bytes: ?[]const u8) Io.Writer.Error!void {
    var head: [17]u8 = undefined;
    head[0] = tag;
    std.mem.writeInt(u64, head[1..9], key.at, .little);
    std.mem.writeInt(u32, head[9..13], key.ord, .little);
    var crc = std.hash.Crc32.init();
    if (bytes) |b| {
        std.mem.writeInt(u32, head[13..17], @intCast(b.len), .little);
        crc.update(&head);
        crc.update(b);
        try w.writeAll(&head);
        try w.writeAll(b);
    } else {
        crc.update(head[0..13]);
        try w.writeAll(head[0..13]);
    }
    try w.writeInt(u32, crc.final(), .little);
}

// -- the timeline --------------------------------------------------------------

/// The console stream's arrival times, live, recorded or replayed. Hangs off
/// `InputStream.timeline`; every query goes through `read` or `pending`
/// with the clock of the device asking.
pub const Timeline = struct {
    gpa: Allocator,
    arrivals: std.ArrayList(Arrival) = .empty,
    /// The last query's clock, and how many queries there have been at it.
    q_at: u64 = 0,
    q_ord: u32 = 0,
    /// The latest query there has been: the frontier. Only a query there
    /// reads the source; one behind it (the debugger went back) is
    /// answered from the arrivals alone, or input typed now would land in
    /// the past.
    high: ?Key = null,
    /// Replay: where the recording ended. The query there stops the run.
    end: ?Key = null,
    /// The end was reached (recorded or replayed), and a stop asked for.
    ended: bool = false,
    /// The arrivals came from a log, not from the source.
    replaying: bool = false,
    /// Recording: the log, written and flushed a record at a time.
    out: ?*Io.Writer = null,
    write_failed: bool = false,
    /// Set to end the run at the next block boundary (the engine's
    /// `stop_requested`).
    stop: ?*bool = null,
    /// A link's end (PLAN.md M33 FT-12, src/core/linkset.zig): its
    /// arrivals are put in by the set at its boundaries (`arrive`), or
    /// replayed from its link log, and more can always come.
    link: bool = false,

    /// A timeline of a replay: `log`'s arrivals, its end, and its data
    /// as `s`'s (borrowed: the log must outlive the run).
    pub fn replay(gpa: Allocator, s: *InputStream, log: *const Log) Allocator.Error!Timeline {
        var t: Timeline = .{ .gpa = gpa, .end = log.end, .replaying = true };
        try t.arrivals.appendSlice(gpa, log.arrivals);
        s.reset(log.data);
        return t;
    }

    pub fn deinit(self: *Timeline) void {
        self.arrivals.deinit(self.gpa);
    }

    /// One byte for the guest, if one has arrived by `now` and is unread.
    pub fn read(self: *Timeline, s: *InputStream, now: u64) ?u8 {
        if (s.pos >= self.query(s, now)) return null;
        defer s.pos += 1;
        return s.data[s.pos];
    }

    /// Has a byte arrived by `now` that the guest has not read?
    pub fn pending(self: *Timeline, s: *InputStream, now: u64) bool {
        return s.pos < self.query(s, now);
    }

    /// A query at `now`: its key, what the source has (at the frontier
    /// only: behind it, the timeline already says), and how many bytes
    /// have arrived as of it.
    fn query(self: *Timeline, s: *InputStream, now: u64) usize {
        if (now != self.q_at) {
            self.q_at = now;
            self.q_ord = 0;
        }
        const key: Key = .{ .at = now, .ord = self.q_ord };
        self.q_ord +|= 1;
        const frontier = if (self.high) |h| h.order(key) == .lt else true;
        if (frontier) self.high = key;
        if (frontier and !self.ended) {
            const had = if (self.arrivals.items.len == 0) 0 else self.arrivals.items[self.arrivals.items.len - 1].end;
            if (s.data.len <= had) s.poll();
            if (s.data.len > had) {
                self.arrivals.append(self.gpa, .{ .key = key, .end = s.data.len }) catch {};
                if (self.out) |w| self.put(w, 'A', key, s.data[had..]);
            } else if (self.out != null and s.pos >= s.data.len and if (s.live) |l| l.eof else true) {
                // The source has closed and the guest has read it all:
                // the end of the recording, and of the run.
                if (self.out) |w| self.put(w, 'E', key, null);
                self.finish();
            }
        }
        if (self.end) |e| if (!self.ended and e.order(key) != .gt) self.finish();
        return self.visible(key, .lte);
    }

    /// Can more input still come (`InputStream.awaiting`)? From a log: its
    /// end, or bytes not yet arrived, are ahead; from a live source: it is
    /// open.
    pub fn awaiting(self: *const Timeline, s: *const InputStream) bool {
        if (self.link) return true;
        if (self.ended) return false;
        if (self.replaying) return self.end != null or self.seen() < s.data.len;
        const l = s.live orelse return false;
        return !l.eof;
    }

    /// A link's bytes arrive at `at`, the receiving machine's clock
    /// (PLAN.md M33 FT-12): appended to `data`, the stream's backing (which
    /// `s` is pointed at again), at a key after every query so far and
    /// every arrival -- so no query already answered would answer
    /// otherwise, and a replay of the key (the link log's record) sees
    /// what this run saw. The key used.
    pub fn arrive(self: *Timeline, s: *InputStream, data: *std.ArrayList(u8), at: u64, bytes: []const u8) Allocator.Error!Key {
        var key: Key = .{ .at = at, .ord = 0 };
        if (self.high) |h| if (key.order(h) != .gt) {
            key = .{ .at = h.at, .ord = h.ord +| 1 };
        };
        const a = self.arrivals.items;
        if (a.len > 0 and key.order(a[a.len - 1].key) == .lt) key = a[a.len - 1].key;
        try data.appendSlice(self.gpa, bytes);
        s.data = data.items;
        try self.arrivals.append(self.gpa, .{ .key = key, .end = data.items.len });
        return key;
    }

    fn finish(self: *Timeline) void {
        self.ended = true;
        if (self.stop) |p| p.* = true;
    }

    fn put(self: *Timeline, w: *Io.Writer, tag: u8, key: Key, bytes: ?[]const u8) void {
        if (self.write_failed) return;
        writeRecord(w, tag, key, bytes) catch {
            self.write_failed = true;
            return;
        };
        w.flush() catch {
            self.write_failed = true;
        };
    }

    /// Bytes arrived as of `key` (`.lte`: at it or before; `.lt`: before).
    fn visible(self: *const Timeline, key: Key, how: enum { lt, lte }) usize {
        const a = self.arrivals.items;
        // The first arrival after the cut, by binary search.
        var lo: usize = 0;
        var hi: usize = a.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            const o = a[mid].key.order(key);
            const before = if (how == .lte) o != .gt else o == .lt;
            if (before) lo = mid + 1 else hi = mid;
        }
        return if (lo == 0) 0 else a[lo - 1].end;
    }

    /// Bytes arrived as of the last query: the log position a snapshot
    /// records.
    pub fn seen(self: *const Timeline) usize {
        return self.visible(.{ .at = self.q_at, .ord = self.q_ord }, .lt);
    }

    /// What a snapshot records of the timeline.
    pub const Position = struct { seen: u64, q_at: u64, q_ord: u32, hash: u64 };

    pub fn position(self: *const Timeline, s: *const InputStream) Position {
        const n = @min(self.seen(), s.data.len);
        return .{ .seen = n, .q_at = self.q_at, .q_ord = self.q_ord, .hash = std.hash.Wyhash.hash(0, s.data[0..n]) };
    }

    /// Back to a snapshot's position (the stream's `pos` is restored with
    /// the rest of the engine state). Unchecked: see `checkRestore`.
    pub fn restore(self: *Timeline, p: Position) void {
        self.q_at = p.q_at;
        self.q_ord = p.q_ord;
        // A replay that passed its end and came back is not over.
        if (self.end) |e| self.ended = e.order(.{ .at = p.q_at, .ord = p.q_ord }) == .lt;
    }

    /// Can a snapshot taken at `p` continue under this timeline? Null if
    /// so; else why not. A replay must hold the input the snapshot had
    /// seen, byte for byte and arriving when it did; a recording can start
    /// only from a snapshot that had seen none. Live input without a log
    /// starts afresh from anything.
    pub fn checkRestore(self: *const Timeline, s: *const InputStream, p: Position, diag: *Diagnostic) ?[]const u8 {
        if (!self.replaying and self.out == null) return null;
        if (self.out != null) {
            if (p.seen == 0) return null;
            diag.set("the snapshot had already received {d} byte(s) of console input; record from a snapshot taken before any, or replay the log it was recorded with", .{p.seen});
            return diag.message();
        }
        if (p.seen > s.data.len) {
            diag.set("the snapshot had received {d} byte(s) of console input, the log holds {d}", .{ p.seen, s.data.len });
        } else if (p.seen > 0 and std.hash.Wyhash.hash(0, s.data[0..@intCast(p.seen)]) != p.hash) {
            diag.set("the console input the snapshot had received is not the log's", .{});
        } else if (self.visible(.{ .at = p.q_at, .ord = p.q_ord }, .lt) != p.seen) {
            diag.set("the log's input arrives at other times than the snapshot's run saw it", .{});
        } else return null;
        return diag.message();
    }
};

// -- tests ---------------------------------------------------------------------

const testing = std.testing;

const test_id: Identity = .{ .machine = @splat(0x11), .image = @splat(0x22) };

fn sampleLog(w: *Io.Writer) !void {
    try writeHeader(w, test_id, 7);
    try writeRecord(w, 'A', .{ .at = 100, .ord = 0 }, "ls\n");
    try writeRecord(w, 'A', .{ .at = 100, .ord = 3 }, "echo");
    try writeRecord(w, 'A', .{ .at = 900, .ord = 1 }, "\n");
    try writeRecord(w, 'E', .{ .at = 2000, .ord = 0 }, null);
}

test "an input log round-trips" {
    var buf: Io.Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    try sampleLog(&buf.writer);
    var d: Diagnostic = .{};
    var log = try parse(testing.allocator, buf.written(), &d);
    defer log.deinit(testing.allocator);
    try testing.expectEqual(7, log.start);
    try testing.expectEqualStrings("ls\necho\n", log.data);
    try testing.expectEqual(3, log.arrivals.len);
    try testing.expectEqual(Arrival{ .key = .{ .at = 100, .ord = 3 }, .end = 7 }, log.arrivals[1]);
    try testing.expectEqual(Key{ .at = 2000, .ord = 0 }, log.end.?);
    try testing.expectEqual(null, log.check(test_id, &d));
}

test "a truncated, corrupt or foreign input log is refused, saying why" {
    const gpa = testing.allocator;
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    try sampleLog(&buf.writer);
    const good = buf.written();
    var d: Diagnostic = .{};

    try testing.expectError(error.NotAnInputLog, parse(gpa, "LBSNAP\x00\x00xxxxxxxx", &d));
    try testing.expectError(error.Truncated, parse(gpa, good[0 .. header_len - 1], &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "header") != null);
    // Cut inside each record: never a short log taken for a whole one.
    var cut: usize = header_len + 1;
    while (cut < good.len) : (cut += 1) {
        const r = parse(gpa, good[0..cut], &d);
        if (r) |l| {
            var log = l;
            log.deinit(gpa);
            // Only a cut between records parses.
            try testing.expect(cut == header_len + 24 or cut == header_len + 24 + 25 or cut == header_len + 24 + 25 + 22);
        } else |e| {
            try testing.expectEqual(error.Truncated, e);
            try testing.expect(std.mem.indexOf(u8, d.message(), "cut short") != null);
        }
    }

    const bad = try gpa.dupe(u8, good);
    defer gpa.free(bad);
    bad[header_len + 18] ^= 1; // a byte of "ls\n"
    try testing.expectError(error.Corrupt, parse(gpa, bad, &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "checksum") != null);
    bad[header_len + 18] ^= 1;
    bad[header_len] = 'Z';
    try testing.expectError(error.Corrupt, parse(gpa, bad, &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "unknown tag") != null);
    bad[header_len] = 'A';
    bad[8] = 9;
    try testing.expectError(error.UnsupportedVersion, parse(gpa, bad, &d));
    bad[8] = version;

    var log = try parse(gpa, bad, &d);
    defer log.deinit(gpa);
    var other = test_id;
    other.image[5] ^= 1;
    try testing.expect(std.mem.indexOf(u8, log.check(other, &d).?, "another image") != null);
    other = test_id;
    other.machine[0] ^= 1;
    try testing.expect(std.mem.indexOf(u8, log.check(other, &d).?, "another machine file") != null);
}

test "records out of order or after the end are corrupt" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    try writeHeader(&buf.writer, test_id, 0);
    try writeRecord(&buf.writer, 'A', .{ .at = 5, .ord = 1 }, "a");
    try writeRecord(&buf.writer, 'A', .{ .at = 5, .ord = 0 }, "b");
    try testing.expectError(error.Corrupt, parse(gpa, buf.written(), &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "out of order") != null);

    buf.clearRetainingCapacity();
    try writeHeader(&buf.writer, test_id, 0);
    try writeRecord(&buf.writer, 'E', .{ .at = 5, .ord = 0 }, null);
    try writeRecord(&buf.writer, 'A', .{ .at = 6, .ord = 0 }, "b");
    try testing.expectError(error.Corrupt, parse(gpa, buf.written(), &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "end record") != null);
}

test "a log's kind: console by default, frames for an Ethernet link end, each record whole (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    try writeHeader(&buf.writer, test_id, 0);
    var log = try parse(gpa, buf.written(), &d);
    try testing.expectEqual(Kind.console, log.kind);
    log.deinit(gpa);
    buf.clearRetainingCapacity();
    try writeHeaderOf(&buf.writer, .frames, test_id, 0);
    try writeRecord(&buf.writer, 'A', .{ .at = 5, .ord = 0 }, "frame-1");
    try writeRecord(&buf.writer, 'A', .{ .at = 5, .ord = 1 }, "f2");
    log = try parse(gpa, buf.written(), &d);
    defer log.deinit(gpa);
    try testing.expectEqual(Kind.frames, log.kind);
    try testing.expectEqual(@as(usize, 2), log.arrivals.len);
    try testing.expectEqualStrings("frame-1", log.data[0..log.arrivals[0].end]);
    try testing.expectEqualStrings("f2", log.data[log.arrivals[0].end..log.arrivals[1].end]);
}

test "a link log's set end: last, in set time, read back with why (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    try writeHeader(&buf.writer, test_id, 0);
    try writeRecord(&buf.writer, 'A', .{ .at = 500, .ord = 0 }, "p");
    // Set time in ns may be below the clock keys: no order with them.
    try writeSetEnd(&buf.writer, .{ .ns = 400, .why = 1 });
    var log = try parse(gpa, buf.written(), &d);
    defer log.deinit(gpa);
    try testing.expectEqual(SetEnd{ .ns = 400, .why = 1 }, log.set_end.?);
    try testing.expectEqual(null, log.end);
    try testing.expectEqualStrings("p", log.data);

    try writeRecord(&buf.writer, 'A', .{ .at = 600, .ord = 0 }, "q");
    try testing.expectError(error.Corrupt, parse(gpa, buf.written(), &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "end record") != null);
}

test "a replay answers each query as the recording did" {
    const gpa = testing.allocator;
    const linux = std.os.linux;
    // Record from a live source (a pipe): the guest polls twice at clock
    // 10, and "hi" arrives between the two; it reads both bytes, and the
    // pipe closes.
    var fds: [2]i32 = undefined;
    try testing.expectEqual(0, linux.pipe2(&fds, .{}));
    defer _ = linux.close(fds[0]);
    var live: InputStream.Live = .{ .fd = fds[0], .gpa = gpa };
    defer live.buf.deinit(gpa);
    var src: InputStream = .{ .live = &live };
    var rec: Timeline = .{ .gpa = gpa };
    defer rec.deinit();
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    rec.out = &buf.writer;
    try writeHeader(&buf.writer, test_id, 0);
    try testing.expect(!rec.pending(&src, 10));
    try testing.expectEqual(2, linux.write(fds[1], "hi", 2));
    try testing.expect(rec.pending(&src, 10));
    try testing.expectEqual(@as(?u8, 'h'), rec.read(&src, 10));
    try testing.expectEqual(@as(?u8, 'i'), rec.read(&src, 11));
    _ = linux.close(fds[1]);
    try testing.expect(!rec.ended);
    try testing.expectEqual(@as(?u8, null), rec.read(&src, 11));
    // The source closed and the guest has read it all: the end.
    try testing.expect(rec.ended);

    var d: Diagnostic = .{};
    var log = try parse(gpa, buf.written(), &d);
    defer log.deinit(gpa);
    try testing.expectEqual(Key{ .at = 11, .ord = 1 }, log.end.?);

    var s: InputStream = .{};
    var stop = false;
    var rep = try Timeline.replay(gpa, &s, &log);
    defer rep.deinit();
    rep.stop = &stop;
    try testing.expect(!rep.pending(&s, 10));
    try testing.expect(rep.pending(&s, 10));
    const p = rep.position(&s);
    try testing.expectEqual(@as(?u8, 'h'), rep.read(&s, 10));
    try testing.expectEqual(@as(?u8, 'i'), rep.read(&s, 11));
    try testing.expect(!stop);
    try testing.expectEqual(@as(?u8, null), rep.read(&s, 11));
    try testing.expect(stop and rep.ended);

    // Back to the snapshot position: the same answers again.
    try testing.expectEqual(null, rep.checkRestore(&s, p, &d));
    rep.restore(p);
    s.pos = 0;
    try testing.expect(!rep.ended);
    try testing.expectEqual(@as(?u8, 'h'), rep.read(&s, 10));
    // A position that saw bytes the log does not hold is refused.
    try testing.expect(rep.checkRestore(&s, .{ .seen = 1, .q_at = 10, .q_ord = 2, .hash = 0 }, &d) != null);
    try testing.expect(rep.checkRestore(&s, .{ .seen = 0, .q_at = 10, .q_ord = 2, .hash = std.hash.Wyhash.hash(0, "") }, &d) != null);
}

test "behind the frontier, live input is answered from the timeline" {
    // The debugger went back: input typed since must not land in the past.
    const gpa = testing.allocator;
    const linux = std.os.linux;
    var fds: [2]i32 = undefined;
    try testing.expectEqual(0, linux.pipe2(&fds, .{}));
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var live: InputStream.Live = .{ .fd = fds[0], .gpa = gpa };
    defer live.buf.deinit(gpa);
    var s: InputStream = .{ .live = &live };
    var t: Timeline = .{ .gpa = gpa };
    defer t.deinit();
    try testing.expect(!t.pending(&s, 10));
    const back = t.position(&s);
    try testing.expectEqual(1, linux.write(fds[1], "x", 1));
    try testing.expectEqual(@as(?u8, 'x'), t.read(&s, 20));
    t.restore(back);
    s.pos = 0;
    try testing.expectEqual(1, linux.write(fds[1], "y", 1));
    try testing.expect(!t.pending(&s, 15)); // "x" came at 20, "y" not yet
    try testing.expectEqual(@as(?u8, 'x'), t.read(&s, 20));
    try testing.expectEqual(@as(?u8, 'y'), t.read(&s, 25));
    try testing.expectEqual(2, t.arrivals.items.len);
}

test "a link's arrivals: at their time, never before a query already answered, replayed alike (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    var s: InputStream = .{};
    var t: Timeline = .{ .gpa = gpa, .link = true };
    defer t.deinit();
    try testing.expect(t.awaiting(&s));
    // Bytes due at 50, put in at a boundary before: unseen until 50.
    try testing.expectEqual(Key{ .at = 50, .ord = 0 }, try t.arrive(&s, &data, 50, "ab"));
    try testing.expect(!t.pending(&s, 49));
    try testing.expectEqual(@as(?u8, 'a'), t.read(&s, 50));
    // The guest asked at 60 (twice); bytes due at 55, put in only now,
    // come after the queries that did not see them.
    try testing.expectEqual(@as(?u8, 'b'), t.read(&s, 60));
    try testing.expectEqual(@as(?u8, null), t.read(&s, 60));
    const k = try t.arrive(&s, &data, 55, "c");
    try testing.expectEqual(Key{ .at = 60, .ord = 2 }, k);
    try testing.expectEqual(@as(?u8, 'c'), t.read(&s, 60));
    try testing.expect(t.awaiting(&s));

    // The link log of those arrivals, replayed alone: the same answers.
    var buf: Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    try writeHeader(&buf.writer, test_id, 0);
    for (t.arrivals.items, 0..) |a, i| {
        const from = if (i == 0) 0 else t.arrivals.items[i - 1].end;
        try writeRecord(&buf.writer, 'A', a.key, data.items[from..a.end]);
    }
    var d: Diagnostic = .{};
    var log = try parse(gpa, buf.written(), &d);
    defer log.deinit(gpa);
    var s2: InputStream = .{};
    var r = try Timeline.replay(gpa, &s2, &log);
    defer r.deinit();
    r.link = true;
    try testing.expect(!r.pending(&s2, 49));
    try testing.expectEqual(@as(?u8, 'a'), r.read(&s2, 50));
    try testing.expectEqual(@as(?u8, 'b'), r.read(&s2, 60));
    try testing.expectEqual(@as(?u8, null), r.read(&s2, 60));
    try testing.expectEqual(@as(?u8, 'c'), r.read(&s2, 60));
}
