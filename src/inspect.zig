//! `ladybug inspect FILE [--machine M] [--format F]`: what an image is
//! and where it goes, without running it (PLAN.md M17). The detected
//! format and its header fields, the segments, the entry, and for a raw
//! image the base finder's top candidates with their scores.
//!
//! Also `autoBase`, which is `ladybug emu --base auto`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const loader = @import("loader.zig");
const formats = @import("image_formats.zig");
const basefind = @import("basefind.zig");
const machine_file = @import("emu/machine_file.zig");

/// The base finder's instruction set for a machine.
pub fn archOf(desc: *const machine_file.Machine) basefind.Arch {
    if (desc.isMProfile()) return .thumb;
    if (desc.aArch()) |a| return if (a == .v8a) .a64 else .arm;
    if (desc.mipsArch()) |m| return if (m == .mips32r2) .mips_be else .mips_le;
    if (desc.isRiscv() or desc.isRiscv64()) return .riscv32;
    return .any;
}

/// The ELF/container architecture a machine runs.
pub fn elfArchOf(desc: *const machine_file.Machine) ?loader.ElfArch {
    if (desc.isMProfile()) return .arm;
    if (desc.aArch()) |a| return if (a == .v8a) .aarch64 else .arm;
    if (desc.mipsArch()) |m| return if (m == .mips32r2) .mips else .mipsel;
    if (desc.isRiscv()) return .riscv32;
    if (desc.isRiscv64()) return .riscv64;
    if (desc.isX86()) return .x86;
    return null;
}

/// The machine's ROM and RAM, for the base finder.
pub fn regionsOf(desc: *const machine_file.Machine, buf: []basefind.Region) []basefind.Region {
    const load = desc.flashRegion();
    var n: usize = 0;
    for (desc.memory) |r| {
        if (r.kind == .alias or n == buf.len) continue;
        buf[n] = .{
            .base = r.base,
            .size = r.size,
            .ram = r.kind == .ram,
            .load = if (load) |l| std.mem.eql(u8, l.name, r.name) else false,
        };
        n += 1;
    }
    return buf[0..n];
}

fn readMachine(gpa: Allocator, io: Io, path: []const u8, err: *Io.Writer) !?machine_file.Machine {
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 20)) catch |e| {
        try err.print("ladybug: cannot read machine file '{s}': {t}\n", .{ path, e });
        return null;
    };
    defer gpa.free(text);
    var d = machine_file.Diagnostic{};
    return machine_file.parse(gpa, text, &d) catch |e| {
        try err.print("ladybug: {s}: {t}\n", .{ path, e });
        return null;
    };
}

/// What `--base auto` decided.
pub const Auto = union(enum) {
    /// The image has its own addresses (ELF, a container): no base needed.
    not_raw,
    base: u64,
    /// No clear winner, or the machine or image could not be read (the
    /// message has been printed).
    failed,
};

/// `ladybug emu --base auto`: run the base finder over a raw image for
/// the machine, and say what it found on `err`.
pub fn autoBase(gpa: Allocator, io: Io, machine_path: []const u8, image_path: []const u8, format: ?loader.Format, err: *Io.Writer) !Auto {
    var desc = (try readMachine(gpa, io, machine_path, err)) orelse return .failed;
    defer desc.deinit();
    const bytes = Io.Dir.cwd().readFileAlloc(io, image_path, gpa, .limited(loader.MAX_IMAGE_BYTES)) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ image_path, e });
        return .failed;
    };
    defer gpa.free(bytes);
    if ((format orelse formats.detect(bytes)) != .flat) return .not_raw;
    var rbuf: [32]basefind.Region = undefined;
    const r = try basefind.find(gpa, bytes, archOf(&desc), regionsOf(&desc, &rbuf));
    const top = r.top();
    if (r.base) |b| {
        try err.print("ladybug: --base auto: 0x{x:0>8} ", .{b});
        try r.explain(err);
        try err.writeAll("\n");
        return .{ .base = b };
    }
    try err.print("ladybug: --base auto: no clear base for '{s}'", .{image_path});
    if (top.len > 0) try err.print(" (best 0x{x:0>8})", .{top[0].base});
    try err.writeAll(" ");
    try r.explain(err);
    try err.writeAll("; give --base ADDR\n");
    return .failed;
}

const usage =
    \\usage: ladybug inspect FILE [--machine M] [--format F]
    \\
    \\  The detected format (ELF, Intel HEX, S-records, uImage, FIT, Android
    \\  boot image, else raw), its header, the segments and the entry. For a
    \\  raw image, the base finder's top candidates for the machine M (without
    \\  one: anywhere in 4 GiB, by strings alone).
    \\
;

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var path: []const u8 = "";
    var machine_path: []const u8 = "";
    var format: ?loader.Format = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--machine") or std.mem.eql(u8, a, "-M")) {
            i += 1;
            if (i == args.len) return usageError(err, "--machine needs a value");
            machine_path = args[i];
        } else if (std.mem.eql(u8, a, "--format")) {
            i += 1;
            if (i == args.len) return usageError(err, "--format needs a value");
            format = loader.Format.parse(args[i]) orelse return usageError(err, "unknown --format");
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

    var desc: ?machine_file.Machine = null;
    defer if (desc) |*d| d.deinit();
    if (machine_path.len > 0) {
        desc = (try readMachine(gpa, io, machine_path, err)) orelse return 3;
    }

    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(loader.MAX_IMAGE_BYTES)) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ path, e });
        return 1;
    };
    defer gpa.free(bytes);
    const fmt = format orelse formats.detect(bytes);
    try out.print("{s}: {s}, {d} bytes\n", .{ path, fmt.name(), bytes.len });
    try formats.describe(out, bytes, fmt);

    if (fmt != .flat) {
        var d = formats.Diagnostic{};
        const owned = try gpa.dupe(u8, bytes);
        var img = loader.parseOwnedWith(gpa, owned, .{
            .arch = if (desc) |*m| elfArchOf(m) else null,
            .format = fmt,
            .diag = &d,
        }) catch |e| {
            // The parser takes the bytes on success only.
            gpa.free(owned);
            try err.print("ladybug: '{s}' is not a usable {s}: {t}", .{ path, fmt.name(), e });
            if (d.line > 0) try err.print(" at line {d}", .{d.line});
            if (d.detail.len > 0) try err.print(" ({s})", .{d.detail});
            try err.writeAll("\n");
            return 1;
        };
        defer img.deinit();
        try out.writeAll("segments:\n");
        for (img.segments) |s| {
            var pb: [3]u8 = undefined;
            try out.print("  0x{x:0>8}-0x{x:0>8}  {d:>9} bytes  {s}\n", .{ s.addr, s.addr + s.data.len, s.data.len, s.perms(&pb) });
            if (s.zero_len > 0) try out.print("  0x{x:0>8}-0x{x:0>8}  {d:>9} bytes  zeroed\n", .{ s.addr + s.data.len, s.end(), s.zero_len });
        }
        try out.print("entry: 0x{x:0>8}\n", .{img.entry});
        return 0;
    }

    try out.writeAll("segments: none (a raw image has no addresses; --base gives one)\n");
    var rbuf: [32]basefind.Region = undefined;
    const regions: []const basefind.Region = if (desc) |*m| regionsOf(m, &rbuf) else &.{};
    const arch: basefind.Arch = if (desc) |*m| archOf(m) else .any;
    const r = try basefind.find(gpa, bytes, arch, regions);
    try out.print("base finder: {s} ({s}; {d} targets, {d} distinct pointers)\n", .{
        r.method.name(),
        if (desc != null) machine_path else "no machine: strings only, anywhere in 4 GiB",
        r.targets,
        r.pointers,
    });
    if (r.method != .linux_header and r.method != .reset_vector) for (r.top()) |c| try out.print("  0x{x:0>8}  score {d}\n", .{ c.base, c.score });
    if (r.base) |b| {
        try out.print("base: 0x{x:0>8} ", .{b});
    } else {
        try out.writeAll("base: no clear base ");
    }
    try r.explain(out);
    try out.writeAll("\n");
    return 0;
}

fn usageError(err: *Io.Writer, what: []const u8) !u8 {
    try err.print("ladybug inspect: {s}\n\n{s}", .{ what, usage });
    return 2;
}
