//! `ladybug mcp`, `ladybug diff`, `ladybug bdiff` and `ladybug ci` (PLAN.md M27 AG-4,
//! AG-5, M28 PK-3, M31 RE-1): all are Python (python/ladybug/mcp.py, diff.py,
//! bdiff.py, ci.py) over the C API's
//! bindings, so this command only finds them and replaces the process with
//! the interpreter -- stdin and stdout pass straight through, which an MCP
//! client on stdio needs.
//!
//! What it sets up, so the Python side drives *this* build:
//!   - `LADYBUG_LIB`: the `libladybug.so` installed beside this binary
//!     (`../lib`), when there is one;
//!   - `LADYBUG_BIN`: this binary (the diff and `scaffold` run it);
//!   - `LADYBUG_SRC`: the source tree it was built from (the QEMU oracles
//!     in tests/firmware), unless already set;
//!   - `PYTHONPATH`: the package -- `$LADYBUG_PYTHONPATH` when it holds
//!     one (the wheel's console script sets it, PLAN.md M28 PK-1), else
//!     the source tree's `python/` when it is still there, else the copy
//!     `zig build` installs in `share/ladybug/python`.
//! The interpreter is `$LADYBUG_PYTHON`, else `python3` on the PATH.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const build_options = @import("build_options");

pub const Tool = enum { mcp, diff, hwtrace, bdiff, ci, model };

fn exists(io: Io, path: []const u8) bool {
    Io.Dir.accessAbsolute(io, path, .{}) catch return false;
    return true;
}

/// Where the package is: the directory to put on PYTHONPATH, or null.
pub fn packageDir(gpa: Allocator, io: Io, prefix: []const u8, given: ?[]const u8) !?[]u8 {
    if (given) |dir| {
        const init = try std.fs.path.join(gpa, &.{ dir, "ladybug", "__init__.py" });
        defer gpa.free(init);
        if (exists(io, init)) return try gpa.dupe(u8, dir);
    }
    const src = try std.fs.path.join(gpa, &.{ build_options.src_root, "python" });
    const src_init = try std.fs.path.join(gpa, &.{ src, "ladybug", "__init__.py" });
    defer gpa.free(src_init);
    if (exists(io, src_init)) return src;
    gpa.free(src);
    const inst = try std.fs.path.join(gpa, &.{ prefix, "share", "ladybug", "python" });
    const inst_init = try std.fs.path.join(gpa, &.{ inst, "ladybug", "__init__.py" });
    defer gpa.free(inst_init);
    if (exists(io, inst_init)) return inst;
    gpa.free(inst);
    return null;
}

/// Replace this process with `python -m ladybug.<tool> ARGS...`. Returns
/// only on failure, with the exit status to use.
pub fn exec(gpa: Allocator, io: Io, env: *std.process.Environ.Map, tool: Tool, args: []const []const u8, err: *Io.Writer) !u8 {
    const exe = std.process.executablePathAlloc(io, gpa) catch |e| {
        try err.print("ladybug {t}: cannot find this executable: {t}\n", .{ tool, e });
        return 3;
    };
    defer gpa.free(exe);
    const bin_dir = std.fs.path.dirname(exe) orelse ".";
    const prefix = std.fs.path.dirname(bin_dir) orelse ".";
    const pkg = try packageDir(gpa, io, prefix, env.get("LADYBUG_PYTHONPATH")) orelse {
        try err.print("ladybug {t}: the Python package (python/ladybug) is neither in the source tree ({s}) nor installed under {s}/share/ladybug/python\n", .{ tool, build_options.src_root, prefix });
        return 3;
    };
    defer gpa.free(pkg);

    const lib = try std.fs.path.join(gpa, &.{ prefix, "lib", if (@import("builtin").os.tag == .macos) "libladybug.dylib" else "libladybug.so" });
    defer gpa.free(lib);
    if (exists(io, lib)) try env.put("LADYBUG_LIB", lib);
    try env.put("LADYBUG_BIN", exe);
    if (env.get("LADYBUG_SRC") == null) try env.put("LADYBUG_SRC", build_options.src_root);
    const pp = if (env.get("PYTHONPATH")) |old| try std.fmt.allocPrint(gpa, "{s}:{s}", .{ pkg, old }) else try gpa.dupe(u8, pkg);
    defer gpa.free(pp);
    try env.put("PYTHONPATH", pp);

    const python = env.get("LADYBUG_PYTHON") orelse "python3";
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ python, "-m", switch (tool) {
        .mcp => "ladybug.mcp",
        .diff => "ladybug.diff",
        .hwtrace => "ladybug.hwtrace",
        .bdiff => "ladybug.bdiff",
        .ci => "ladybug.ci",
        .model => "ladybug.modelgen",
    } });
    try argv.appendSlice(gpa, args);
    try err.flush();
    const e = std.process.replace(io, .{ .argv = argv.items, .environ_map = env });
    try err.print("ladybug {t}: cannot run {s}: {t} (set LADYBUG_PYTHON to a Python 3.10+ interpreter)\n", .{ tool, python, e });
    return 3;
}
