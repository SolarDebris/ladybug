//! Crash triage's pure parts (PLAN.md M28 FZ-5): what makes two crashes
//! the same, what kind of bug a crash is, and how to make its input small.
//!
//! The campaign (src/fuzz/fuzz_triage.zig) gives every crashing exec a cheap
//! `key` -- the stop's kind and where (for a fetch from nowhere, the link
//! register: the wild pc is the input's, the call that took it is the
//! bug's) -- and replays the first few inputs of each key with a shadow
//! call stack, whose frames make the `signature`. A bucket is a
//! signature.

const std = @import("std");
const Allocator = std.mem.Allocator;
const engine_mod = @import("../emu/engine.zig");
const Stop = engine_mod.Stop;
const fuzz = @import("fuzz.zig");
const sanitizer = @import("sanitizer.zig");
const aj = @import("../frontend/agent_json.zig");

/// What a crash is, by stop and sanitizer.
pub const What = struct {
    /// The stop's kind, `sanitizer`'s kind, or `crash-output`.
    kind: []const u8,
    /// A sanitizer finding.
    san: ?sanitizer.Kind = null,
    /// The pc the crash is at; for a fetch from nowhere, where the wild
    /// pc came from (the link register at the stop) if known.
    where: u64,
    /// A fetch from nowhere (or an undefined instruction where no code
    /// is): the pc itself was bad.
    wild_pc: bool = false,
};

pub fn what(r: fuzz.ExecResult, link: ?u64, code: []const [2]u64) What {
    if (r.sanitizer) |f| return .{ .kind = f.kind.name(), .san = f.kind, .where = f.pc };
    if (r.marker) |m| return .{ .kind = "crash-output", .where = std.hash.Wyhash.hash(0, m.text) };
    return switch (r.stop) {
        .unmapped_fetch => .{ .kind = aj.stopKind(r.stop), .where = link orelse 0, .wild_pc = true },
        .invalid_state => |v| .{ .kind = aj.stopKind(r.stop), .where = v.pc, .wild_pc = true },
        .mem_fault => |f| if (f.kind == .fetch)
            .{ .kind = aj.stopKind(r.stop), .where = link orelse f.pc, .wild_pc = true }
        else
            .{ .kind = aj.stopKind(r.stop), .where = f.pc },
        .undefined_instruction => |u| if (inCode(code, u.pc))
            .{ .kind = aj.stopKind(r.stop), .where = u.pc }
        else
            .{ .kind = aj.stopKind(r.stop), .where = link orelse u.pc, .wild_pc = true },
        else => .{ .kind = aj.stopKind(r.stop), .where = aj.stopPc(r.stop) orelse 0 },
    };
}

fn inCode(code: []const [2]u64, pc: u64) bool {
    for (code) |c| if (pc >= c[0] and pc < c[1]) return true;
    // Nothing known of the code: say it is.
    return code.len == 0;
}

/// The cheap key: kind and where.
pub fn key(w: What) u64 {
    var h = std.hash.Wyhash.init(0x7a1a);
    h.update(w.kind);
    h.update(std.mem.asBytes(&w.where));
    return h.final();
}

/// The signature: kind, where, and the frames of the call stack.
pub fn signature(w: What, frames: []const u64) u64 {
    var h = std.hash.Wyhash.init(0x5165);
    h.update(w.kind);
    h.update(std.mem.asBytes(&w.where));
    for (frames) |f| h.update(std.mem.asBytes(&f));
    return h.final();
}

/// What the taint replay learned (`emu --triage`'s tracker): was the
/// faulting address, or the pc, computed from the input? Null: unknown.
pub const Taint = struct { addr: bool = false, pc: bool = false };

/// The bug class: `bad-pc` (control flow went where no code is: a
/// corrupted pointer or return address), `write-what-where` (a faulting
/// write whose address the input decided), `write-out-of-bounds`,
/// `read-out-of-bounds`, the sanitizer's kind, `crash-output`, or the
/// stop's kind for the rest.
pub fn class(r: fuzz.ExecResult, w: What, taint: ?Taint) []const u8 {
    if (w.san) |k| return k.name();
    if (r.marker != null) return "crash-output";
    if (w.wild_pc) return "bad-pc";
    return switch (r.stop) {
        .mem_fault => |f| switch (f.kind) {
            .write => if (taint != null and taint.?.addr) "write-what-where" else "write-out-of-bounds",
            .read => "read-out-of-bounds",
            .fetch => "bad-pc",
        },
        else => w.kind,
    };
}

/// Make `input` smaller while `still` holds for it (it must for `input`):
/// chunks removed, from halves down to single bytes, then each byte left
/// set to zero where that holds too. At most `budget` calls to `still`.
/// Returns an owned slice.
pub fn minimize(
    gpa: Allocator,
    input: []const u8,
    ctx: anytype,
    comptime still: fn (@TypeOf(ctx), []const u8) bool,
    budget: usize,
) Allocator.Error![]u8 {
    var cur = try gpa.dupe(u8, input);
    errdefer gpa.free(cur);
    var tries: usize = 0;
    var cand = try gpa.alloc(u8, input.len);
    defer gpa.free(cand);
    var chunk = cur.len / 2;
    while (chunk >= 1 and tries < budget) : (chunk /= 2) {
        var pos: usize = 0;
        while (pos < cur.len and tries < budget) {
            const n = @min(chunk, cur.len - pos);
            const len = cur.len - n;
            if (len == 0) {
                pos += n;
                continue;
            }
            @memcpy(cand[0..pos], cur[0..pos]);
            @memcpy(cand[pos..len], cur[pos + n ..]);
            tries += 1;
            if (still(ctx, cand[0..len])) {
                @memcpy(cur[0..len], cand[0..len]);
                cur = try gpa.realloc(cur, len);
            } else pos += n;
        }
    }
    for (0..cur.len) |i| {
        if (tries >= budget) break;
        if (cur[i] == 0) continue;
        const was = cur[i];
        cur[i] = 0;
        tries += 1;
        if (!still(ctx, cur)) cur[i] = was;
    }
    return cur;
}

const testing = std.testing;

test "minimisation keeps what the crash needs and zeroes the rest" {
    // The "crash": a 'K' somewhere, then a 7 two bytes after it.
    const Pred = struct {
        fn still(_: void, in: []const u8) bool {
            for (in, 0..) |c, i| if (c == 'K' and i + 2 < in.len and in[i + 2] == 7) return true;
            return false;
        }
    };
    const input = "abcdefK!\x07xyz0123456789";
    const m = try minimize(testing.allocator, input, {}, Pred.still, 1000);
    defer testing.allocator.free(m);
    try testing.expectEqualSlices(u8, &.{ 'K', 0, 7 }, m);
}

test "a fetch from nowhere is keyed by where it came from, not the wild pc" {
    const a = fuzz.ExecResult{ .stop = .{ .unmapped_fetch = 0x4141 }, .outcome = .crash, .retired = 1, .new_edges = 0, .pages_restored = 0 };
    const b = fuzz.ExecResult{ .stop = .{ .unmapped_fetch = 0x4242 }, .outcome = .crash, .retired = 1, .new_edges = 0, .pages_restored = 0 };
    const wa = what(a, 0x8000_0100, &.{});
    try testing.expectEqual(key(wa), key(what(b, 0x8000_0100, &.{})));
    try testing.expect(key(wa) != key(what(b, 0x8000_0200, &.{})));
    try testing.expectEqualStrings("bad-pc", class(a, wa, null));
    try testing.expect(signature(wa, &.{0x10}) != signature(wa, &.{0x20}));

    const w = fuzz.ExecResult{ .stop = .{ .mem_fault = .{ .pc = 0x10, .addr = 0x4141, .kind = .write, .err = error.Unmapped } }, .outcome = .crash, .retired = 1, .new_edges = 0, .pages_restored = 0 };
    try testing.expectEqualStrings("write-what-where", class(w, what(w, null, &.{}), .{ .addr = true }));
    try testing.expectEqualStrings("write-out-of-bounds", class(w, what(w, null, &.{}), .{}));
    // An undefined instruction in the code is itself; outside it, a bad pc.
    const u = fuzz.ExecResult{ .stop = .{ .undefined_instruction = .{ .pc = 0xfb00, .insn = 0 } }, .outcome = .crash, .retired = 1, .new_edges = 0, .pages_restored = 0 };
    try testing.expectEqualStrings("bad-pc", class(u, what(u, 0x1640, &.{.{ 0x1000, 0x2000 }}), null));
    try testing.expectEqualStrings("undefined_instruction", class(u, what(u, null, &.{.{ 0xf000, 0x10000 }}), null));
}
