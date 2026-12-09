//! Checks the C API's Zig side (`frontend/capi.zig`) against
//! `include/ladybug.h`, the way `plugin_abi_verify.zig` checks the plugin
//! header and `kvm/abi_verify.zig` the kernel's: the header is the contract,
//! and the compiler proves the exports agree with it (PLAN.md M32 ST-8).
//!
//! Checked at compile time, every mismatch listed in one compile error:
//!
//!   - the set of `export fn`s equals the set of `lb_*` functions the header
//!     declares;
//!   - each one's parameter count, every parameter type and the return type;
//!   - the five structs (and the hook and console callbacks inside them):
//!     size, alignment, and each field's name, offset and type;
//!   - every enum's values against the header's constants, and the API
//!     version.
//!
//! The exports are not `pub`, so no other file can name them. Their
//! signatures are read from capi.zig's source instead (`export fn` at the
//! start of a line) and each type in them is resolved by the compiler: the
//! builtin types by name, anything else as capi.zig's `pub` declaration of
//! that name. A type this reader cannot spell is a compile error naming it,
//! not a silent pass.
//!
//! Types are compared for the ABI, not the spelling: a Zig pointer of any
//! size (`*`, `[*]`, `[*:0]`, optional or not) matches a C pointer to the
//! same thing with the same constness; `*Machine` (a Zig struct C never
//! sees inside) matches `lb_machine *`; and translate-c renders the
//! header's enums as `c_uint`, which matches a Zig enum or integer of the
//! same width -- C leaves an enum's underlying type to the compiler.

const std = @import("std");
const capi = @import("ladybug").capi;
const c = @cImport(@cInclude("ladybug.h"));

/// The files whose `export fn`s are the C API.
const sources = [_][]const u8{@embedFile("frontend/capi.zig")};

/// Zig types C sees only behind a pointer, and the opaque C type each is.
const opaque_pairs = .{.{ capi.Machine, c.lb_machine }};

/// The structs, Zig and C. Each is also checked wherever a signature or a
/// field reaches it; listed here so a struct no function uses yet is still
/// held to the header.
const struct_pairs = .{
    .{ capi.OpenOptions, c.lb_open_options },
    .{ capi.CStop, c.lb_stop },
    .{ capi.CRegion, c.lb_region },
    .{ capi.HookEvent, c.lb_hook_event },
    .{ capi.HookOptions, c.lb_hook_options },
};

/// The enums, and the prefix of their constants in the header. `Status.ok`
/// is `LB_OK`; every other constant is the prefix and the upper-cased name.
const enum_pairs = .{
    .{ capi.Status, "LB_ERR_" },
    .{ capi.StopKind, "LB_STOP_" },
    .{ capi.RegionKind, "LB_REGION_" },
    .{ capi.HookKind, "LB_HOOK_" },
};

// -- reading the exports from the source ---------------------------------------

const Export = struct {
    name: []const u8,
    params: []const []const u8,
    ret: []const u8,
};

fn trim(comptime s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

/// Every `export fn` in `src`: name, parameter types, return type, as text.
fn parseExports(comptime src: []const u8) []const Export {
    comptime {
        var out: []const Export = &.{};
        var pos: usize = 0;
        while (pos < src.len) {
            const eol = std.mem.indexOfScalarPos(u8, src, pos, '\n') orelse src.len;
            var line = trim(src[pos..eol]);
            const start = pos;
            pos = eol + 1;
            if (std.mem.startsWith(u8, line, "pub ")) line = trim(line[4..]);
            if (!std.mem.startsWith(u8, line, "export fn ")) continue;
            // The signature runs from `export fn` to the `{` at depth 0: it
            // may be wrapped over several lines.
            const sig_start = std.mem.indexOfPos(u8, src, start, "export fn ").? + "export fn ".len;
            const open = std.mem.indexOfScalarPos(u8, src, sig_start, '(').?;
            const name = trim(src[sig_start..open]);
            var depth: usize = 0;
            var i = open;
            var params: []const []const u8 = &.{};
            var from = open + 1;
            while (true) : (i += 1) {
                switch (src[i]) {
                    '(', '[' => depth += 1,
                    ']' => depth -= 1,
                    ')' => {
                        depth -= 1;
                        if (depth == 0) break;
                    },
                    ',' => if (depth == 1) {
                        params = params ++ .{paramType(src[from..i], name)};
                        from = i + 1;
                    },
                    else => {},
                }
            }
            if (trim(src[from..i]).len != 0) params = params ++ .{paramType(src[from..i], name)};
            const body = std.mem.indexOfScalarPos(u8, src, i, '{').?;
            out = out ++ .{Export{ .name = name, .params = params, .ret = trim(src[i + 1 .. body]) }};
            pos = body;
        }
        return out;
    }
}

fn paramType(comptime p: []const u8, comptime fn_name: []const u8) []const u8 {
    const colon = std.mem.indexOfScalar(u8, p, ':') orelse
        @compileError("capi_abi_verify: cannot read a parameter of " ++ fn_name ++ ": `" ++ trim(p) ++ "`");
    return trim(p[colon + 1 ..]);
}

/// The type a capi.zig type expression names.
fn resolve(comptime text: []const u8) type {
    const t = trim(text);
    if (std.mem.startsWith(u8, t, "?")) return ?resolve(t[1..]);
    if (std.mem.startsWith(u8, t, "*const ")) return *const resolve(t["*const ".len..]);
    if (std.mem.startsWith(u8, t, "*")) return *resolve(t[1..]);
    if (std.mem.startsWith(u8, t, "[*:0]const ")) return [*:0]const resolve(t["[*:0]const ".len..]);
    if (std.mem.startsWith(u8, t, "[*:0]")) return [*:0]resolve(t["[*:0]".len..]);
    if (std.mem.startsWith(u8, t, "[*]const ")) return [*]const resolve(t["[*]const ".len..]);
    if (std.mem.startsWith(u8, t, "[*]")) return [*]resolve(t["[*]".len..]);
    const builtins = .{
        .{ "void", void },     .{ "anyopaque", anyopaque }, .{ "bool", bool },
        .{ "u8", u8 },         .{ "u16", u16 },             .{ "u32", u32 },
        .{ "u64", u64 },       .{ "i32", i32 },             .{ "i64", i64 },
        .{ "usize", usize },   .{ "isize", isize },         .{ "c_int", c_int },
        .{ "c_uint", c_uint },
    };
    inline for (builtins) |b| if (std.mem.eql(u8, t, b[0])) return b[1];
    for (t) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '_'))
        @compileError("capi_abi_verify: cannot read the type `" ++ t ++ "` in an export of capi.zig");
    if (!@hasDecl(capi, t)) @compileError("capi_abi_verify: `" ++ t ++ "` is not a pub declaration of capi.zig");
    return @field(capi, t);
}

// -- comparing types for the ABI -----------------------------------------------

const Ptr = struct { is_const: bool, child: type };

/// The pointer `T` is, seen from C: optional or not, of any size.
fn asPointer(comptime T: type) ?Ptr {
    const U = switch (@typeInfo(T)) {
        .optional => |o| o.child,
        else => T,
    };
    return switch (@typeInfo(U)) {
        .pointer => |p| if (p.size == .slice) null else .{ .is_const = p.is_const, .child = p.child },
        else => null,
    };
}

/// Why Zig type `Z` is not C type `C` for the ABI, or null when it is.
fn mismatch(comptime Z: type, comptime C: type) ?[]const u8 {
    if (Z == C) return null;
    const zp = asPointer(Z);
    const cp = asPointer(C);
    if (zp != null or cp != null) {
        if (zp == null or cp == null) return @typeName(Z) ++ " against " ++ @typeName(C);
        if (zp.?.is_const != cp.?.is_const)
            return @typeName(Z) ++ " against " ++ @typeName(C) ++ " (constness)";
        return pointeeMismatch(zp.?.child, cp.?.child);
    }
    switch (@typeInfo(Z)) {
        .int => |zi| switch (@typeInfo(C)) {
            .int => |ci| {
                if (zi.bits == ci.bits and (zi.signedness == ci.signedness or C == c_uint)) return null;
            },
            else => {},
        },
        .@"enum" => |ze| switch (@typeInfo(C)) {
            .int => |ci| if (@typeInfo(ze.tag_type).int.bits == ci.bits and (C == c_uint or C == c_int)) return null,
            else => {},
        },
        .@"struct" => return structMismatch(Z, C),
        else => {},
    }
    return @typeName(Z) ++ " against " ++ @typeName(C);
}

fn pointeeMismatch(comptime Z: type, comptime C: type) ?[]const u8 {
    inline for (opaque_pairs) |pair| {
        if (Z == pair[0] or C == pair[1]) {
            if (Z == pair[0] and C == pair[1]) return null;
            return "*" ++ @typeName(Z) ++ " against *" ++ @typeName(C);
        }
    }
    if (@typeInfo(Z) == .@"fn" and @typeInfo(C) == .@"fn") return fnMismatch(Z, C);
    return mismatch(Z, C);
}

fn structMismatch(comptime Z: type, comptime C: type) ?[]const u8 {
    const what = @typeName(Z) ++ " against " ++ @typeName(C);
    const zs = @typeInfo(Z).@"struct";
    if (zs.layout != .@"extern") return what ++ ": not an extern struct";
    if (@typeInfo(C) != .@"struct") return what;
    const cs = @typeInfo(C).@"struct";
    if (@sizeOf(Z) != @sizeOf(C)) return std.fmt.comptimePrint("{s}: size {d} against {d}", .{ what, @sizeOf(Z), @sizeOf(C) });
    if (@alignOf(Z) != @alignOf(C)) return std.fmt.comptimePrint("{s}: align {d} against {d}", .{ what, @alignOf(Z), @alignOf(C) });
    if (zs.fields.len != cs.fields.len)
        return std.fmt.comptimePrint("{s}: {d} fields against {d}", .{ what, zs.fields.len, cs.fields.len });
    for (zs.fields, cs.fields) |zf, cf| {
        if (!std.mem.eql(u8, zf.name, cf.name)) return what ++ ": field `" ++ zf.name ++ "` against `" ++ cf.name ++ "`";
        if (@offsetOf(Z, zf.name) != @offsetOf(C, cf.name))
            return std.fmt.comptimePrint("{s}: `{s}` at {d} against {d}", .{ what, zf.name, @offsetOf(Z, zf.name), @offsetOf(C, cf.name) });
        if (mismatch(zf.type, cf.type)) |why| return what ++ ": `" ++ zf.name ++ "`: " ++ why;
    }
    return null;
}

fn fnMismatch(comptime Z: type, comptime C: type) ?[]const u8 {
    const zf = @typeInfo(Z).@"fn";
    const cf = @typeInfo(C).@"fn";
    if (std.meta.activeTag(zf.calling_convention) != std.meta.activeTag(cf.calling_convention))
        return "the calling convention";
    if (zf.params.len != cf.params.len)
        return std.fmt.comptimePrint("{d} parameters against {d}", .{ zf.params.len, cf.params.len });
    for (zf.params, cf.params, 0..) |zp, cp, i| {
        if (mismatch(zp.type.?, cp.type.?)) |why| return std.fmt.comptimePrint("parameter {d}: {s}", .{ i + 1, why });
    }
    if (mismatch(zf.return_type.?, cf.return_type.?)) |why| return "the return type: " ++ why;
    return null;
}

// -- the checks ------------------------------------------------------------------

fn upper(comptime s: []const u8) []const u8 {
    comptime {
        var buf: [s.len]u8 = undefined;
        for (s, 0..) |ch, i| buf[i] = std.ascii.toUpper(ch);
        const out = buf;
        return &out;
    }
}

fn isHeaderFn(comptime name: []const u8) bool {
    if (!std.mem.startsWith(u8, name, "lb_")) return false;
    return @typeInfo(@TypeOf(@field(c, name))) == .@"fn";
}

/// Every disagreement between capi.zig and the header, one per line.
fn problems() []const u8 {
    comptime {
        @setEvalBranchQuota(20_000_000);
        var out: []const u8 = "";
        var exports: []const Export = &.{};
        for (sources) |src| exports = exports ++ parseExports(src);

        // The two sets of names.
        for (exports) |e| {
            if (!@hasDecl(c, e.name) or !isHeaderFn(e.name)) {
                out = out ++ "\n  " ++ e.name ++ ": exported by capi.zig, not declared in ladybug.h";
                continue;
            }
            const C = @typeInfo(@TypeOf(@field(c, e.name))).@"fn";
            if (C.params.len != e.params.len) {
                out = out ++ std.fmt.comptimePrint("\n  {s}: {d} parameters in capi.zig, {d} in ladybug.h", .{ e.name, e.params.len, C.params.len });
                continue;
            }
            for (e.params, C.params, 0..) |zp, cp, i| {
                if (mismatch(resolve(zp), cp.type.?)) |why|
                    out = out ++ std.fmt.comptimePrint("\n  {s}: parameter {d}: {s}", .{ e.name, i + 1, why });
            }
            if (mismatch(resolve(e.ret), C.return_type.?)) |why|
                out = out ++ "\n  " ++ e.name ++ ": the return type: " ++ why;
        }
        for (@typeInfo(c).@"struct".decls) |d| {
            if (!std.mem.startsWith(u8, d.name, "lb_") or !isHeaderFn(d.name)) continue;
            const found = for (exports) |e| {
                if (std.mem.eql(u8, e.name, d.name)) break true;
            } else false;
            if (!found) out = out ++ "\n  " ++ d.name ++ ": declared in ladybug.h, not exported by capi.zig";
        }

        for (struct_pairs) |pair| {
            if (structMismatch(pair[0], pair[1])) |why| out = out ++ "\n  " ++ why;
        }

        for (enum_pairs) |pair| {
            const E = pair[0];
            const prefix = pair[1];
            var want: usize = 0;
            for (@typeInfo(E).@"enum".fields) |f| {
                const cname = if (E == capi.Status and std.mem.eql(u8, f.name, "ok")) "LB_OK" else prefix ++ upper(f.name);
                if (!@hasDecl(c, cname)) {
                    out = out ++ "\n  " ++ @typeName(E) ++ "." ++ f.name ++ ": no " ++ cname ++ " in ladybug.h";
                } else if (@field(c, cname) != f.value) {
                    out = out ++ std.fmt.comptimePrint("\n  {s}: {d} in ladybug.h, {s}.{s} = {d}", .{ cname, @field(c, cname), @typeName(E), f.name, f.value });
                }
                if (!std.mem.eql(u8, cname, "LB_OK")) want += 1;
            }
            var have: usize = 0;
            for (@typeInfo(c).@"struct".decls) |d| {
                if (std.mem.startsWith(u8, d.name, prefix)) have += 1;
            }
            if (have != want)
                out = out ++ std.fmt.comptimePrint("\n  {s}: {d} {s}* constants in ladybug.h, {d} values in capi.zig", .{ @typeName(E), have, prefix, want });
        }

        if (c.LB_API_VERSION != capi.API_VERSION)
            out = out ++ std.fmt.comptimePrint("\n  LB_API_VERSION {d} in ladybug.h, API_VERSION {d} in capi.zig", .{ c.LB_API_VERSION, capi.API_VERSION });
        return out;
    }
}

/// How many `export fn`s were read: a reader that found none would pass
/// every check above.
fn exportCount() usize {
    comptime {
        @setEvalBranchQuota(20_000_000);
        var n: usize = 0;
        for (sources) |src| n += parseExports(src).len;
        return n;
    }
}

test "capi.zig agrees with include/ladybug.h" {
    const found = comptime problems();
    if (found.len != 0) @compileError("capi.zig and include/ladybug.h disagree:" ++ found);
    // Every header function was matched to an export, so this is the
    // header's count too.
    try std.testing.expect(comptime exportCount() > 50);
}
