//! The GDB stub's view of a core's registers (PLAN.md M16): what a
//! frontend declares as `gdb`, and the target description built from it.
//!
//! A frontend's `gdb` namespace has
//!
//!   arch         the target description's <architecture> ("arm",
//!                "aarch64", "mips", "riscv:rv32", later "i386:x86-64")
//!   features     the features, in order, each a list of registers in GDB's
//!                standard names (`Feature`). GDB numbers the registers
//!                in that order unless a register says otherwise (`regnum`,
//!                which the next one counts on from); the `g` packet is
//!                them all, by number
//!   read(cpu, id) / write(cpu, id, v) the registers a frontend computes
//!                (`From.special`); write returns false for a read-only one
//!   has(cpu, id) (optional) whether the core has a feature, by its `id`;
//!                without it every feature is there
//!   bigEndian(cpu) (optional) the byte order of the `g` packet and of
//!                memory, when it is not little-endian
//!   watch_before (optional, false without) GDB's architecture takes a
//!                watchpoint as stopping before the access and steps over
//!                it itself (`have_nonsteppable_watchpoint`: ARM, AArch64,
//!                MIPS, RISC-V; not x86), so the stub reports a hit from
//!                the instruction before
//!
//! Every other register is a register of the state schema
//! (`emu.trace.schemaOf(F.State)`), named as the schema names it, so the
//! table does not depend on the state's layout: a register wider than its
//! schema entry takes the entries after it (a D register is two S words).
//! x86 (org.gnu.gdb.i386.core, .sse, .64bit) is one more such table in
//! its frontend.

const std = @import("std");
const Io = std.Io;

pub const From = union(enum) {
    /// A register of the state schema, by name.
    state: []const u8,
    /// One the frontend computes: `gdb.read(cpu, id)`.
    special: u16,
    /// Reads as zero, ignores a write: a register GDB insists on that the
    /// core does not have (a MIPS FPU's on a 24Kc).
    zero,
};

pub const Reg = struct {
    name: []const u8,
    bits: u16 = 32,
    /// GDB's type: `int`, `code_ptr`, `data_ptr`, `ieee_double`, ...
    type: []const u8 = "int",
    /// GDB's number, where it is not the previous register's plus one.
    regnum: ?u16 = null,
    group: ?[]const u8 = null,
    from: From,
};

pub const Feature = struct {
    name: []const u8,
    regs: []const Reg,
    /// What `gdb.has` is asked about (empty: always there).
    id: []const u8 = "",
};

/// `name` with `n` appended for each of `count` registers, from the
/// schema's `prefix<k>` (k = first + i * step): r0..r12, d0..d31 over
/// s-pairs, and so on.
pub fn seq(
    comptime name: []const u8,
    comptime count: usize,
    comptime prefix: []const u8,
    comptime first: usize,
    comptime step: usize,
    comptime proto: Reg,
) [count]Reg {
    @setEvalBranchQuota(100_000);
    var out: [count]Reg = undefined;
    for (&out, 0..) |*r, i| {
        r.* = proto;
        r.name = std.fmt.comptimePrint("{s}{d}", .{ name, i });
        r.from = .{ .state = std.fmt.comptimePrint("{s}{d}", .{ prefix, first + i * step }) };
    }
    return out;
}

/// `names[i]` from the schema's `prefix<i + first>`.
pub fn named(comptime names: []const []const u8, comptime prefix: []const u8, comptime first: usize, comptime proto: Reg) [names.len]Reg {
    @setEvalBranchQuota(100_000);
    var out: [names.len]Reg = undefined;
    for (&out, names, 0..) |*r, n, i| {
        r.* = proto;
        r.name = n;
        r.from = .{ .state = std.fmt.comptimePrint("{s}{d}", .{ prefix, first + i }) };
    }
    return out;
}

/// The target description: `<architecture>`, then each feature present
/// (`present[i]`) with its registers numbered as `numbers` gives them.
pub fn writeXml(w: *Io.Writer, arch: []const u8, features: []const Feature, present: []const bool) Io.Writer.Error!void {
    try w.writeAll("<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n<target version=\"1.0\">\n");
    try w.print("<architecture>{s}</architecture>\n", .{arch});
    var next: u32 = 0;
    for (features, present) |f, on| {
        if (!on) continue;
        try w.print("<feature name=\"{s}\">\n", .{f.name});
        for (f.regs) |r| {
            const n = r.regnum orelse next;
            next = n + 1;
            try w.print("  <reg name=\"{s}\" bitsize=\"{d}\" regnum=\"{d}\" type=\"{s}\"", .{ r.name, r.bits, n, r.type });
            if (r.group) |g| try w.print(" group=\"{s}\"", .{g});
            try w.writeAll("/>\n");
        }
        try w.writeAll("</feature>\n");
    }
    try w.writeAll("</target>\n");
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the target description numbers registers on from an explicit regnum" {
    const core = [_]Reg{
        .{ .name = "r0", .from = .{ .state = "r0" } },
        .{ .name = "pc", .type = "code_ptr", .from = .{ .state = "r15" } },
        .{ .name = "cpsr", .regnum = 25, .from = .{ .special = 0 } },
    };
    const vfp = [_]Reg{.{ .name = "fpscr", .from = .{ .state = "fpscr" } }};
    const fs = [_]Feature{
        .{ .name = "org.gnu.gdb.arm.core", .regs = &core },
        .{ .name = "org.gnu.gdb.arm.vfp", .regs = &vfp, .id = "vfp" },
    };
    var buf: [1024]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try writeXml(&w, "arm", &fs, &.{ true, true });
    const x = w.buffered();
    try testing.expect(std.mem.indexOf(u8, x, "<architecture>arm</architecture>") != null);
    try testing.expect(std.mem.indexOf(u8, x, "name=\"pc\" bitsize=\"32\" regnum=\"1\" type=\"code_ptr\"") != null);
    try testing.expect(std.mem.indexOf(u8, x, "name=\"cpsr\" bitsize=\"32\" regnum=\"25\"") != null);
    try testing.expect(std.mem.indexOf(u8, x, "name=\"fpscr\" bitsize=\"32\" regnum=\"26\"") != null);

    w = Io.Writer.fixed(&buf);
    try writeXml(&w, "arm", &fs, &.{ true, false });
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "vfp") == null);
}

test "seq and named fill a feature from the schema's names" {
    const d = comptime seq("d", 4, "s", 0, 2, .{ .name = "", .bits = 64, .type = "ieee_double", .from = .zero });
    try testing.expectEqualStrings("d3", d[3].name);
    try testing.expectEqualStrings("s6", d[3].from.state);
    const n = comptime named(&.{ "zero", "ra", "sp" }, "x", 0, .{ .name = "", .from = .zero });
    try testing.expectEqualStrings("sp", n[2].name);
    try testing.expectEqualStrings("x2", n[2].from.state);
}
