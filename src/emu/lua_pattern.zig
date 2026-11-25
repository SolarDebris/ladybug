//! A cost check for Lua patterns, so a plugin cannot hang ladybug inside
//! `string.find` and friends.
//!
//! Lua's pattern matcher (lstrlib.c) backtracks, and a pattern like
//! `("a*"):rep(30) .. "b"` takes exponential time -- all of it inside one C
//! function, where the instruction-count hook that stops runaway Lua code
//! never runs. So the sandbox's `find`, `match`, `gmatch` and `gsub` first
//! run this: a faithful port of Lua 5.4's `match` that counts its steps and
//! gives up past a budget. Only if the whole operation (every start position,
//! every match gsub/gmatch would make) fits the budget does the real function
//! run -- and it then does exactly the same work, so it is bounded too.
//!
//! This is a check, not a matcher: it never produces captures for the
//! script. A malformed pattern reports `.malformed` with Lua's own error
//! text (`Why`), which the sandbox raises itself -- the real matcher never
//! sees a pattern the check could not finish.

const std = @import("std");

pub const Verdict = enum { ok, too_costly, malformed };

const MAXCAPTURES = 32; // LUA_MAXCAPTURES
const MAXCCALLS = 200; // lstrlib's recursion limit
const CAP_UNFINISHED: isize = -1;
const CAP_POSITION: isize = -2;

const Stop = error{ Costly, Malformed };

/// Why a pattern is malformed: lstrlib's error text, word for word.
pub const Why = struct {
    buf: [64]u8 = undefined,
    len: usize = 0,

    pub fn text(self: *const Why) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Why, comptime fmt: []const u8, args: anytype) void {
        const out: []const u8 = std.fmt.bufPrint(&self.buf, fmt, args) catch "";
        self.len = out.len;
    }
};

const State = struct {
    src: []const u8,
    pat: []const u8,
    steps: u64,
    why: Why = .{},
    depth: u32 = MAXCCALLS,
    level: u32 = 0,
    cap_init: [MAXCAPTURES]usize = undefined,
    cap_len: [MAXCAPTURES]isize = undefined,

    fn step(self: *State) Stop!void {
        if (self.steps == 0) return error.Costly;
        self.steps -= 1;
    }

    fn p(self: *State, i: usize) u8 {
        return if (i < self.pat.len) self.pat[i] else 0;
    }

    fn s(self: *State, i: usize) u8 {
        return if (i < self.src.len) self.src[i] else 0;
    }

    fn malformed(self: *State, comptime fmt: []const u8, args: anytype) Stop {
        self.why.set(fmt, args);
        return error.Malformed;
    }

    fn reprep(self: *State) void {
        self.depth = MAXCCALLS;
        self.level = 0;
    }

    fn classEnd(self: *State, pi: usize) Stop!usize {
        var i = pi;
        const c = self.p(i);
        i += 1;
        switch (c) {
            '%' => {
                if (i >= self.pat.len) return self.malformed("malformed pattern (ends with '%')", .{});
                return i + 1;
            },
            '[' => {
                if (self.p(i) == '^') i += 1;
                while (true) {
                    if (i >= self.pat.len) return self.malformed("malformed pattern (missing ']')", .{});
                    const ch = self.pat[i];
                    i += 1;
                    if (ch == '%' and i < self.pat.len) i += 1;
                    if (self.p(i) == ']') break;
                }
                return i + 1;
            },
            else => return i,
        }
    }

    fn singleMatch(self: *State, si: usize, pi: usize, ep: usize) bool {
        if (si >= self.src.len) return false;
        const c = self.src[si];
        return switch (self.p(pi)) {
            '.' => true,
            '%' => matchClass(c, self.p(pi + 1)),
            '[' => self.matchBracketClass(c, pi, ep - 1),
            else => self.p(pi) == c,
        };
    }

    fn matchBracketClass(self: *State, c: u8, pi0: usize, ec: usize) bool {
        var pi = pi0;
        var sig = true;
        if (self.p(pi + 1) == '^') {
            sig = false;
            pi += 1;
        }
        pi += 1;
        while (pi < ec) : (pi += 1) {
            if (self.p(pi) == '%') {
                pi += 1;
                if (matchClass(c, self.p(pi))) return sig;
            } else if (self.p(pi + 1) == '-' and pi + 2 < ec) {
                pi += 2;
                if (self.p(pi - 2) <= c and c <= self.p(pi)) return sig;
            } else if (self.p(pi) == c) return sig;
        }
        return !sig;
    }

    fn match(self: *State, si0: usize, pi0: usize) Stop!?usize {
        if (self.depth == 0) return self.malformed("pattern too complex", .{});
        self.depth -= 1;
        defer self.depth += 1;
        var si: ?usize = si0;
        var pi = pi0;
        while (true) {
            try self.step();
            const cur = si.?;
            if (pi == self.pat.len) return cur;
            switch (self.p(pi)) {
                '(' => {
                    if (self.p(pi + 1) == ')') return self.startCapture(cur, pi + 2, CAP_POSITION);
                    return self.startCapture(cur, pi + 1, CAP_UNFINISHED);
                },
                ')' => return self.endCapture(cur, pi + 1),
                '$' => if (pi + 1 == self.pat.len) {
                    return if (cur == self.src.len) cur else null;
                },
                '%' => switch (self.p(pi + 1)) {
                    'b' => {
                        si = try self.matchBalance(cur, pi + 2);
                        if (si == null) return null;
                        pi += 4;
                        continue;
                    },
                    'f' => {
                        pi += 2;
                        if (self.p(pi) != '[') return self.malformed("missing '[' after '%f' in pattern", .{});
                        const ep = try self.classEnd(pi);
                        const prev: u8 = if (cur == 0) 0 else self.src[cur - 1];
                        if (!self.matchBracketClass(prev, pi, ep - 1) and self.matchBracketClass(self.s(cur), pi, ep - 1)) {
                            pi = ep;
                            continue;
                        }
                        return null;
                    },
                    '0'...'9' => {
                        si = try self.matchCapture(cur, self.p(pi + 1));
                        if (si == null) return null;
                        pi += 2;
                        continue;
                    },
                    else => {},
                },
                else => {},
            }
            // A pattern class plus an optional suffix.
            const ep = try self.classEnd(pi);
            const suffix = self.p(ep);
            if (!self.singleMatch(cur, pi, ep)) {
                if (suffix == '*' or suffix == '?' or suffix == '-') {
                    pi = ep + 1;
                    continue;
                }
                return null;
            }
            switch (suffix) {
                '?' => {
                    if (try self.match(cur + 1, ep + 1)) |r| return r;
                    pi = ep + 1;
                    continue;
                },
                '+' => return self.maxExpand(cur + 1, pi, ep),
                '*' => return self.maxExpand(cur, pi, ep),
                '-' => return self.minExpand(cur, pi, ep),
                else => {
                    si = cur + 1;
                    pi = ep;
                    continue;
                },
            }
        }
    }

    fn maxExpand(self: *State, si: usize, pi: usize, ep: usize) Stop!?usize {
        var i: usize = 0;
        while (self.singleMatch(si + i, pi, ep)) : (i += 1) try self.step();
        while (true) {
            if (try self.match(si + i, ep + 1)) |r| return r;
            if (i == 0) return null;
            i -= 1;
        }
    }

    fn minExpand(self: *State, si0: usize, pi: usize, ep: usize) Stop!?usize {
        var si = si0;
        while (true) {
            if (try self.match(si, ep + 1)) |r| return r;
            if (!self.singleMatch(si, pi, ep)) return null;
            si += 1;
        }
    }

    fn matchBalance(self: *State, si0: usize, pi: usize) Stop!?usize {
        if (pi + 1 >= self.pat.len) return self.malformed("malformed pattern (missing arguments to '%b')", .{});
        if (si0 >= self.src.len or self.src[si0] != self.pat[pi]) return null;
        const b = self.pat[pi];
        const e = self.pat[pi + 1];
        var cont: usize = 1;
        var si = si0 + 1;
        while (si < self.src.len) : (si += 1) {
            try self.step();
            if (self.src[si] == e) {
                cont -= 1;
                if (cont == 0) return si + 1;
            } else if (self.src[si] == b) cont += 1;
        }
        return null;
    }

    fn startCapture(self: *State, si: usize, pi: usize, what: isize) Stop!?usize {
        if (self.level >= MAXCAPTURES) return self.malformed("too many captures", .{});
        self.cap_init[self.level] = si;
        self.cap_len[self.level] = what;
        self.level += 1;
        const r = try self.match(si, pi);
        if (r == null) self.level -= 1;
        return r;
    }

    fn endCapture(self: *State, si: usize, pi: usize) Stop!?usize {
        var l: isize = @as(isize, @intCast(self.level)) - 1;
        while (l >= 0) : (l -= 1) {
            if (self.cap_len[@intCast(l)] == CAP_UNFINISHED) break;
        }
        if (l < 0) return self.malformed("invalid pattern capture", .{});
        const li: usize = @intCast(l);
        self.cap_len[li] = @intCast(si - self.cap_init[li]);
        const r = try self.match(si, pi);
        if (r == null) self.cap_len[li] = CAP_UNFINISHED;
        return r;
    }

    /// lstrlib's match_capture. A position capture's length is CAP_POSITION,
    /// which as a size_t is huge: the comparison fails and the match
    /// backtracks, like any other mismatch.
    fn matchCapture(self: *State, si: usize, digit: u8) Stop!?usize {
        const l = @as(isize, digit) - '1';
        if (l < 0 or l >= self.level or self.cap_len[@intCast(l)] == CAP_UNFINISHED)
            return self.malformed("invalid capture index %{d}", .{l + 1});
        const li: usize = @intCast(l);
        const len = self.cap_len[li];
        if (len < 0) return null; // a position capture: never matches
        const n: usize = @intCast(len);
        if (self.src.len - si >= n and std.mem.eql(u8, self.src[self.cap_init[li]..][0..n], self.src[si..][0..n])) return si + n;
        return null;
    }
};

fn matchClass(c: u8, cl: u8) bool {
    const res = switch (std.ascii.toLower(cl)) {
        'a' => std.ascii.isAlphabetic(c),
        'c' => std.ascii.isControl(c),
        'd' => std.ascii.isDigit(c),
        'g' => std.ascii.isPrint(c) and c != ' ',
        'l' => std.ascii.isLower(c),
        'p' => std.ascii.isPrint(c) and !std.ascii.isAlphanumeric(c) and c != ' ',
        's' => std.ascii.isWhitespace(c) or c == 0x0b,
        'u' => std.ascii.isUpper(c),
        'w' => std.ascii.isAlphanumeric(c),
        'x' => std.ascii.isHex(c),
        'z' => c == 0,
        else => return cl == c,
    };
    return if (std.ascii.isLower(cl)) res else !res;
}

pub const Op = enum { find, gmatch, gsub };

/// Would the whole operation stay within `budget` matcher steps? `init` is
/// the 0-based start offset; `max_subs` bounds gsub's replacements.
pub fn check(op: Op, src: []const u8, pat0: []const u8, init: usize, max_subs: u64, budget: u64) Verdict {
    var why: Why = .{};
    return checkWhy(op, src, pat0, init, max_subs, budget, &why);
}

/// `check`, with the error text of a malformed pattern in `why`.
pub fn checkWhy(op: Op, src: []const u8, pat0: []const u8, init: usize, max_subs: u64, budget: u64, why: *Why) Verdict {
    var pat = pat0;
    const anchor = pat.len > 0 and pat[0] == '^' and op != .gmatch;
    if (anchor) pat = pat[1..];
    var st = State{ .src = src, .pat = pat, .steps = budget };
    run(&st, op, init, anchor, max_subs) catch |e| return switch (e) {
        error.Costly => .too_costly,
        error.Malformed => blk: {
            why.* = st.why;
            break :blk .malformed;
        },
    };
    return .ok;
}

fn run(st: *State, op: Op, init: usize, anchor: bool, max_subs: u64) Stop!void {
    const end = st.src.len;
    if (init > end) return;
    switch (op) {
        .find => {
            var s1 = init;
            while (true) {
                st.reprep();
                if (try st.match(s1, 0) != null) return;
                s1 += 1;
                if (s1 > end or anchor) return;
            }
        },
        .gmatch => {
            var src = init;
            var last: ?usize = null;
            while (src <= end) {
                st.reprep();
                if (try st.match(src, 0)) |e| {
                    if (last == null or e != last.?) {
                        last = e;
                        src = e;
                        continue;
                    }
                }
                src += 1;
            }
        },
        .gsub => {
            var src = init;
            var last: ?usize = null;
            var n: u64 = 0;
            while (n < max_subs) {
                st.reprep();
                const e = try st.match(src, 0);
                if (e != null) n += 1;
                if (e != null and (last == null or e.? != last.?)) {
                    src = e.?;
                    last = e;
                } else if (src < end) {
                    src += 1;
                } else break;
                if (anchor) break;
            }
        },
    }
}

test "catastrophic backtracking is caught, ordinary patterns pass" {
    const a40 = "a" ** 40;
    const evil = "a*" ** 30 ++ "b";
    try std.testing.expectEqual(Verdict.too_costly, check(.find, a40, evil, 0, 0, 10_000_000));
    try std.testing.expectEqual(Verdict.ok, check(.find, "key=value; other=thing", "(%w+)=(%w+)", 0, 0, 10_000_000));
    try std.testing.expectEqual(Verdict.ok, check(.gsub, "hello world", "o", 0, std.math.maxInt(u64), 1000));
    try std.testing.expectEqual(Verdict.ok, check(.gmatch, "a,b,,c", "[^,]*", 0, 0, 1000));
    try std.testing.expectEqual(Verdict.ok, check(.find, "(nested (parens))", "%b()", 0, 0, 1000));
    try std.testing.expectEqual(Verdict.malformed, check(.find, "x", "[a", 0, 0, 1000));
    try std.testing.expectEqual(Verdict.malformed, check(.find, "x", "%", 0, 0, 1000));
}

test "a position capture used as a back-reference fails to match, as in lstrlib" {
    // Regression: this used to come back `.malformed`, which let the pattern
    // through to Lua's real matcher unbounded.
    const a40 = "a" ** 40;
    const evil = "()" ++ "a*" ** 25 ++ "%1b";
    try std.testing.expectEqual(Verdict.too_costly, check(.find, a40, evil, 0, 0, 10_000_000));
    // Cheap uses still work: `()%1` just never matches.
    try std.testing.expectEqual(Verdict.ok, check(.find, "abc", "()%1", 0, 0, 1000));
}

test "malformed patterns carry lstrlib's error text" {
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "[a", "malformed pattern (missing ']')" },
        .{ "%", "malformed pattern (ends with '%')" },
        .{ "%fx", "missing '[' after '%f' in pattern" },
        .{ "%b", "malformed pattern (missing arguments to '%b')" },
        .{ "x)", "invalid pattern capture" },
        .{ "(x)%2", "invalid capture index %2" },
        .{ "%0", "invalid capture index %0" },
        .{ "(" ** 33, "too many captures" },
    };
    for (cases) |cs| {
        var why: Why = .{};
        try std.testing.expectEqual(Verdict.malformed, checkWhy(.find, "x", cs[0], 0, 0, 100000, &why));
        try std.testing.expectEqualStrings(cs[1], why.text());
    }
}
