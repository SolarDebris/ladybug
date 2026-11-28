//! `ladybug scaffold` (PLAN.md M27 AG-3): a starting point for rehosting
//! an image -- a machine file, and from a peripheral report a Lua model
//! per device the firmware touched -- with every guess written down as one.
//!
//!     ladybug scaffold IMAGE --out DIR [--svd FILE] [--report R.json]
//!                      [--machine M.json] [--arch A] [--cpu C] [--json]
//!
//! What it reads, and from where:
//!
//!   - the architecture: `--arch`, else the ELF's machine, else (a raw
//!     image) a Cortex-M vector table, else it asks for `--arch`;
//!   - the core: `--cpu`, else the SVD's `<cpu>`, else a default named in
//!     the notes;
//!   - the memory map: the ELF's segments (Cortex-M: the code region's
//!     segments are flash, the SRAM region's and the initial stack pointer
//!     RAM), or for a raw Cortex-M image the vector table and M17's base
//!     finder (src/basefind.zig);
//!   - the devices: a report's windows that nothing modelled
//!     (`emu --mmio-report`), each a Lua plugin (docs/plugins.md) with a
//!     register table and the report's `suggest`ion for each register --
//!     the inferred poll bits held, read-back registers as storage --
//!     named and given an interrupt from the SVD where it has them.
//!
//! With `--machine M.json` it extends that machine instead of starting
//! one: the new devices are added to a copy (relative paths in it made
//! absolute, so the copy works from DIR). That is the loop: run with the
//! machine, read the report, scaffold again, edit the guesses that were
//! wrong.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Stringify = std.json.Stringify;

const loader = @import("loader.zig");
const formats = @import("image_formats.zig");
const basefind = @import("basefind.zig");
const svd = @import("svd.zig");
const agent_json = @import("agent_json.zig");

pub const usage =
    \\usage: ladybug scaffold IMAGE --out DIR [options]
    \\
    \\  Write DIR/machine.json for IMAGE and, from a peripheral report, a Lua
    \\  model per device the firmware touched (DIR/periph_<name>.lua). Every
    \\  guess is written down: as a comment in the files, and as a note.
    \\
    \\      --out DIR          where to write (created; existing files are
    \\                         kept unless --force)
    \\      --report FILE      an `emu --mmio-report` file: a model for each
    \\                         unmodelled device it saw
    \\      --svd FILE         CMSIS-SVD: the core, device names, interrupts
    \\      --machine FILE     extend this machine file instead of starting one
    \\      --arch ARCH        armv6m, armv7m, armv8m.main, rv32imac, mips32r2,
    \\                         ... (default: from the ELF or the vector table)
    \\      --cpu CPU          the core (default: from the SVD, or the arch's)
    \\      --force            overwrite files in DIR
    \\      --json             what was written, as JSON (ladybug.scaffold/1)
    \\
;

pub const Options = struct {
    image: []const u8 = "",
    out: []const u8 = "",
    report: []const u8 = "",
    svd: []const u8 = "",
    machine: []const u8 = "",
    arch: []const u8 = "",
    cpu: []const u8 = "",
    force: bool = false,
    json: bool = false,
};

pub const ParseError = error{ MissingValue, UnknownOption, TooManyImages, MissingImage, MissingOut };

pub fn parseArgs(args: []const []const u8, bad: *[]const u8) ParseError!Options {
    var o = Options{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        bad.* = a;
        const fields = .{ .{ "--out", "out" }, .{ "--report", "report" }, .{ "--svd", "svd" }, .{ "--machine", "machine" }, .{ "-M", "machine" }, .{ "--arch", "arch" }, .{ "--cpu", "cpu" } };
        var matched = false;
        inline for (fields) |f| {
            if (!matched and std.mem.eql(u8, a, f[0])) {
                i += 1;
                if (i == args.len) return error.MissingValue;
                @field(o, f[1]) = args[i];
                matched = true;
            }
        }
        if (matched) continue;
        if (std.mem.eql(u8, a, "--force")) {
            o.force = true;
        } else if (std.mem.eql(u8, a, "--json")) {
            o.json = true;
        } else if (a.len > 1 and a[0] == '-') {
            return error.UnknownOption;
        } else {
            if (o.image.len > 0) return error.TooManyImages;
            o.image = a;
        }
    }
    bad.* = "";
    if (o.image.len == 0) return error.MissingImage;
    if (o.out.len == 0) return error.MissingOut;
    return o;
}

// -- planning ---------------------------------------------------------------------

pub const Region = struct { base: u64, size: u64 };

/// The ARM M-profile architecture for a core name (docs/machine-file.md).
pub fn mArchOf(cpu: []const u8) ?[]const u8 {
    const t = [_][2][]const u8{
        .{ "cortex-m0", "armv6m" },       .{ "cortex-m0+", "armv6m" },      .{ "cortex-m0plus", "armv6m" },
        .{ "cortex-m1", "armv6m" },       .{ "cortex-m3", "armv7m" },       .{ "cortex-m4", "armv7m" },
        .{ "cortex-m7", "armv7m" },       .{ "cortex-m23", "armv8m.base" }, .{ "cortex-m33", "armv8m.main" },
        .{ "cortex-m55", "armv8.1m.main" },
    };
    for (t) |e| if (std.mem.eql(u8, cpu, e[0])) return e[1];
    return null;
}

fn isMArch(arch: []const u8) bool {
    return std.mem.startsWith(u8, arch, "armv6m") or std.mem.startsWith(u8, arch, "armv7m") or std.mem.startsWith(u8, arch, "armv8m") or std.mem.startsWith(u8, arch, "armv8.1m");
}

/// The smallest power of two >= n, and >= min.
pub fn pow2Ceil(n: u64, min: u64) u64 {
    var p: u64 = min;
    while (p < n and p != 0) p <<= 1;
    return p;
}

/// A Cortex-M vector table at `bytes`: the initial SP (in SRAM, word
/// aligned) and an odd reset handler.
pub fn vectorTable(bytes: []const u8) ?struct { sp: u32, reset: u32 } {
    if (bytes.len < 8) return null;
    const sp = std.mem.readInt(u32, bytes[0..4], .little);
    const reset = std.mem.readInt(u32, bytes[4..8], .little);
    if (sp & 3 != 0 or reset & 1 == 0) return null;
    // SRAM (0x2...) or the code region's RAM some parts have (CCM, DTCM).
    if (!(sp >= 0x1000_0000 and sp < 0x4000_0000)) return null;
    return .{ .sp = sp, .reset = reset };
}

/// The memory map of a Cortex-M ELF's segments: flash covers what is in
/// the code region, RAM the SRAM region's segments and the initial stack.
pub const MMap = struct {
    flash: ?Region = null,
    ram: ?Region = null,
    /// Code-region segments far (16 MiB or more) from the flash: a part's
    /// configuration words (an nRF's UICR at 0x10001000), as small ROMs.
    extra: [4]?Region = @splat(null),
};

pub fn cortexMMap(segs: []const loader.Segment, sp: ?u32) MMap {
    var r_lo: u64 = std.math.maxInt(u64);
    var r_hi: u64 = 0;
    // The code region's segments, clustered: [lo, hi) each.
    var clusters: [5][2]u64 = undefined;
    var n: usize = 0;
    for (segs) |s| {
        const end = s.addr + s.data.len + s.zero_len;
        const in_sram = s.addr >= 0x2000_0000 and s.addr < 0x4000_0000;
        // A segment with no bytes to load (.bss) is RAM wherever it is.
        if (in_sram or (s.data.len == 0 and s.zero_len > 0)) {
            r_lo = @min(r_lo, s.addr);
            r_hi = @max(r_hi, end);
        } else if (s.data.len > 0) {
            const hi = s.addr + s.data.len;
            var joined = false;
            for (clusters[0..n]) |*c| {
                if (s.addr < c[1] + 0x100_0000 and c[0] < hi + 0x100_0000) {
                    c[0] = @min(c[0], s.addr);
                    c[1] = @max(c[1], hi);
                    joined = true;
                    break;
                }
            }
            if (!joined and n < clusters.len) {
                clusters[n] = .{ s.addr, hi };
                n += 1;
            }
        }
    }
    if (sp) |p| if (p >= 0x2000_0000 and p < 0x4000_0000) {
        r_lo = @min(r_lo, p - 1);
        r_hi = @max(r_hi, p);
    };
    var out = MMap{};
    std.mem.sort([2]u64, clusters[0..n], {}, struct {
        fn lt(_: void, x: [2]u64, y: [2]u64) bool {
            return x[0] < y[0];
        }
    }.lt);
    for (clusters[0..n], 0..) |c, k| {
        if (k == 0) {
            const base = c[0] & ~@as(u64, 0xffff);
            out.flash = .{ .base = base, .size = pow2Ceil(c[1] - base, 0x1_0000) };
        } else {
            const base = c[0] & ~@as(u64, 0xfff);
            out.extra[k - 1] = .{ .base = base, .size = pow2Ceil(c[1] - base, 0x1000) };
        }
    }
    if (r_hi > 0) {
        // SRAM starts at its region's base (0x20000000 on every part
        // ladybug knows); elsewhere, at the 64 KiB below the lowest use.
        const base = if (r_lo >= 0x2000_0000 and r_lo < 0x2100_0000) 0x2000_0000 else r_lo & ~@as(u64, 0xffff);
        out.ram = .{ .base = base, .size = pow2Ceil(r_hi - base, 0x4000) };
    }
    return out;
}

/// One RAM region covering every segment (a bare-metal image that is not
/// Cortex-M), at 1 MiB granularity. `phys` maps a segment's address to
/// the physical one (MIPS's KSEG0/KSEG1).
pub fn coverAll(segs: []const loader.Segment, mips: bool) ?Region {
    var lo: u64 = std.math.maxInt(u64);
    var hi: u64 = 0;
    for (segs) |s| {
        const a = if (mips and s.addr >= 0x8000_0000 and s.addr < 0xc000_0000) s.addr & 0x1fff_ffff else s.addr;
        lo = @min(lo, a);
        hi = @max(hi, a + s.data.len + s.zero_len);
    }
    if (hi == 0) return null;
    const base = lo & ~@as(u64, 0xf_ffff);
    return .{ .base = base, .size = pow2Ceil(hi - base, 0x10_0000) };
}

/// Where an ELF's memory is at run time but not in its load image: a
/// PT_LOAD whose virtual address is not its physical one (`.data`, copied
/// from flash by the startup code: the FE310's `>ram AT>flash`), and the
/// allocated sections no PT_LOAD covers (`.bss` and a stack, often in a
/// PT_NULL). Clustered (16 MiB) into at most `out.len` regions, sizes at
/// 16 KiB granularity: a firmware's RAM, which a load-address map misses.
/// Not for MIPS, whose physical addresses are KSEG0's by design.
pub fn runtimeRam(bytes: []const u8, out: []Region) usize {
    if (bytes.len < 0x34 or !std.mem.eql(u8, bytes[0..4], "\x7fELF") or bytes[5] != 1) return 0;
    const is64 = bytes[4] == 2;
    const rd = struct {
        fn u(b: []const u8, off: u64, n: u8) ?u64 {
            if (off + n > b.len) return null;
            return switch (n) {
                2 => std.mem.readInt(u16, b[off..][0..2], .little),
                4 => std.mem.readInt(u32, b[off..][0..4], .little),
                else => std.mem.readInt(u64, b[off..][0..8], .little),
            };
        }
    }.u;
    const w: u8 = if (is64) 8 else 4;
    const phoff = rd(bytes, if (is64) 0x20 else 0x1c, w) orelse return 0;
    const shoff = rd(bytes, if (is64) 0x28 else 0x20, w) orelse return 0;
    const phentsize = rd(bytes, if (is64) 0x36 else 0x2a, 2) orelse return 0;
    const phnum = rd(bytes, if (is64) 0x38 else 0x2c, 2) orelse return 0;
    const shentsize = rd(bytes, if (is64) 0x3a else 0x2e, 2) orelse return 0;
    const shnum = rd(bytes, if (is64) 0x3c else 0x30, 2) orelse return 0;

    var ranges: [64][2]u64 = undefined;
    var n: usize = 0;
    var loads: [32][2]u64 = undefined; // PT_LOADs by virtual address
    var nl: usize = 0;
    for (0..phnum) |k| {
        const p = phoff + k * phentsize;
        if ((rd(bytes, p, 4) orelse 0) != 1) continue; // PT_LOAD
        const vaddr = rd(bytes, p + if (is64) @as(u64, 0x10) else 0x08, w) orelse continue;
        const paddr = rd(bytes, p + if (is64) @as(u64, 0x18) else 0x0c, w) orelse continue;
        const memsz = rd(bytes, p + if (is64) @as(u64, 0x28) else 0x14, w) orelse continue;
        if (memsz == 0) continue;
        if (nl < loads.len) {
            loads[nl] = .{ vaddr, vaddr + memsz };
            nl += 1;
        }
        if (vaddr != paddr and n < ranges.len) {
            ranges[n] = .{ vaddr, vaddr + memsz };
            n += 1;
        }
    }
    for (0..shnum) |k| {
        const s = shoff + k * shentsize;
        const flags = rd(bytes, s + 8, w) orelse continue;
        if (flags & 2 == 0) continue; // SHF_ALLOC
        const addr = rd(bytes, s + if (is64) @as(u64, 0x10) else 0x0c, w) orelse continue;
        const size = rd(bytes, s + if (is64) @as(u64, 0x20) else 0x14, w) orelse continue;
        if (addr == 0 or size == 0) continue;
        var covered = false;
        for (loads[0..nl]) |l| covered = covered or (addr >= l[0] and addr + size <= l[1]);
        if (!covered and n < ranges.len) {
            ranges[n] = .{ addr, addr + size };
            n += 1;
        }
    }
    // Cluster.
    var m: usize = 0;
    for (ranges[0..n]) |r| {
        var joined = false;
        for (out[0..m]) |*o| {
            const hi = o.base + o.size;
            if (r[0] < hi + 0x100_0000 and o.base < r[1] + 0x100_0000) {
                const lo = @min(o.base, r[0]);
                o.size = @max(hi, r[1]) - lo;
                o.base = lo;
                joined = true;
                break;
            }
        }
        if (!joined and m < out.len) {
            out[m] = .{ .base = r[0], .size = r[1] - r[0] };
            m += 1;
        }
    }
    for (out[0..m]) |*o| {
        const base = o.base & ~@as(u64, 0x3fff);
        o.size = pow2Ceil(o.base + o.size - base, 0x4000);
        o.base = base;
    }
    return m;
}

/// A plugin and model name from a peripheral name: lower case, letters,
/// digits and `_`.
pub fn identifier(buf: []u8, name: []const u8) []const u8 {
    var n: usize = 0;
    for (name) |c| {
        if (n == buf.len) break;
        buf[n] = if (std.ascii.isAlphanumeric(c)) std.ascii.toLower(c) else '_';
        n += 1;
    }
    return buf[0..n];
}

// -- the Lua model -------------------------------------------------------------

/// One register's line in the generated table, from the report.
pub const RegPlan = struct {
    offset: u64,
    name: ?[]const u8,
    rw: bool,
    value: u64,
    set_bits: u64,
    clear_bits: u64,
    why: []const u8,
    reads: u64,
    writes: u64,
    site: ?[]const u8,
};

/// The Lua model for one device. `polls` are the report's sentences for it.
pub fn writeLua(w: *Io.Writer, name: []const u8, title: []const u8, base: u64, source: []const u8, regs: []const RegPlan, polls: []const []const u8) !void {
    try w.print(
        \\-- {s}.lua: a starting model for {s} at 0x{x:0>8}, written by
        \\-- `ladybug scaffold` from {s}.
        \\--
        \\-- GUESSES. Every value below comes from one run: what the firmware
        \\-- wrote, what it read back, and which bits its poll loops test (M10f's
        \\-- inference). Check each against the reference manual, then replace
        \\-- this with a real model (docs/plugins.md); `ladybug emu
        \\-- --mmio-report` again shows what the firmware does with it.
        \\
    , .{ name, title, base, source });
    if (polls.len > 0) {
        try w.writeAll("--\n-- What the report saw:\n");
        for (polls) |p| try w.print("--   {s}\n", .{p});
    }
    try w.writeAll(
        \\
        \\-- offset = { name, the value it reads, rw: writes are kept }
        \\local REGS = {
        \\
    );
    for (regs) |r| {
        try w.print("  [0x{x:0>3}] = {{ name = \"{s}\", reset = 0x{x:0>8}, rw = {s} }},", .{ r.offset, r.name orelse "?", r.value, if (r.rw) "true" else "false" });
        try w.print(" -- guess: {s}; read {d}, written {d}", .{ r.why, r.reads, r.writes });
        if (r.site) |s| try w.print(" ({s})", .{s});
        try w.writeByte('\n');
    }
    try w.writeAll(
        \\}
        \\
        \\-- Bits held set, or clear, on every read: what a poll loop waits for.
        \\local HOLD_SET = {
        \\
    );
    for (regs) |r| if (r.set_bits != 0) try w.print("  [0x{x:0>3}] = 0x{x:0>8}, -- guess\n", .{ r.offset, r.set_bits });
    try w.writeAll("}\nlocal HOLD_CLEAR = {\n");
    for (regs) |r| if (r.clear_bits != 0) try w.print("  [0x{x:0>3}] = 0x{x:0>8}, -- guess\n", .{ r.offset, r.clear_bits });
    try w.print(
        \\}}
        \\
        \\local m = {{ aligned32 = true }}
        \\
        \\function m.create(dev, args)
        \\  local self = {{ regs = {{}} }}
        \\  for off, r in pairs(REGS) do self.regs[off] = r.reset end
        \\  return self
        \\end
        \\
        \\function m.read(self, dev, offset, size)
        \\  local v = self.regs[offset] or 0
        \\  return (v | (HOLD_SET[offset] or 0)) & ~(HOLD_CLEAR[offset] or 0) & 0xffffffff
        \\end
        \\
        \\function m.write(self, dev, offset, size, value)
        \\  local r = REGS[offset]
        \\  -- A register the run never touched is kept as storage.
        \\  if r == nil or r.rw then self.regs[offset] = value & 0xffffffff end
        \\end
        \\
        \\function m.reset(self, dev, kind)
        \\  for off, r in pairs(REGS) do self.regs[off] = r.reset end
        \\end
        \\
        \\return {{ name = "{s}", models = {{ ["{s}"] = m }} }}
        \\
    , .{ name, name });
}

// -- the command ------------------------------------------------------------------

const Plan = struct {
    arena: Allocator,
    notes: std.ArrayList([]const u8) = .empty,
    arch: []const u8 = "",
    cpu: []const u8 = "",
    flash: ?Region = null,
    ram: ?Region = null,
    /// A second RAM cluster (a non-Cortex-M ELF's, from `runtimeRam`).
    extra_ram: ?Region = null,
    extra: [4]?Region = @splat(null),
    vector_table: ?u64 = null,
    entry: ?u64 = null,

    fn note(self: *Plan, comptime fmt: []const u8, args: anytype) !void {
        try self.notes.append(self.arena, try std.fmt.allocPrint(self.arena, fmt, args));
    }
};

fn hexStr(a: Allocator, v: u64) !Value {
    return .{ .string = try std.fmt.allocPrint(a, "0x{x:0>8}", .{v}) };
}

fn parseHex(v: ?Value) ?u64 {
    const x = v orelse return null;
    return switch (x) {
        .string => |s| std.fmt.parseInt(u64, if (std.mem.startsWith(u8, s, "0x")) s[2..] else s, 16) catch null,
        .integer => |i| if (i >= 0) @intCast(i) else null,
        else => null,
    };
}

fn str(v: ?Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn readFile(gpa: Allocator, io: Io, path: []const u8, limit: usize, what: []const u8, err: *Io.Writer) !?[]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(limit)) catch |e| {
        try err.print("ladybug scaffold: cannot read {s} '{s}': {t}\n", .{ what, path, e });
        return null;
    };
}

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var bad: []const u8 = "";
    const o = parseArgs(args, &bad) catch |e| {
        if (args.len == 1 and (std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "--help"))) {
            try out.writeAll(usage);
            return 0;
        }
        try err.print("ladybug scaffold: {s}{s}{s}\n\n{s}", .{ switch (e) {
            error.MissingValue => "option needs a value",
            error.UnknownOption => "unknown option",
            error.TooManyImages => "more than one image given",
            error.MissingImage => "no image given",
            error.MissingOut => "--out DIR is required",
        }, if (bad.len > 0) ": " else "", bad, usage });
        return 2;
    };
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var plan = Plan{ .arena = a };

    const bytes = (try readFile(a, io, o.image, loader.MAX_IMAGE_BYTES, "image", err)) orelse return 3;
    const fmt = formats.detect(bytes);
    var image: ?loader.Image = null;
    defer if (image) |*im| im.deinit();
    if (fmt != .flat) {
        var d = formats.Diagnostic{};
        image = loader.parseOwnedWith(gpa, try gpa.dupe(u8, bytes), .{ .format = fmt, .diag = &d }) catch |e| {
            try err.print("ladybug scaffold: '{s}' is not a usable {s}: {t}\n", .{ o.image, fmt.name(), e });
            return 3;
        };
    }

    var device: ?svd.Device = null;
    defer if (device) |*dv| dv.deinit();
    if (o.svd.len > 0) {
        const text = (try readFile(a, io, o.svd, 64 << 20, "SVD", err)) orelse return 3;
        device = svd.parse(gpa, text) catch |e| {
            try err.print("ladybug scaffold: '{s}' is not a CMSIS-SVD file ladybug can read: {t}\n", .{ o.svd, e });
            return 3;
        };
    }

    // The architecture and the core: an existing machine's, else found.
    const elf_arch = if (fmt == .elf32 or fmt == .elf64) loader.elfArchOf(bytes) else null;
    var base_text: ?[]u8 = null;
    if (o.machine.len > 0) {
        base_text = (try readFile(a, io, o.machine, 1 << 20, "machine file", err)) orelse return 3;
        const v = std.json.parseFromSliceLeaky(Value, a, base_text.?, .{}) catch |e| {
            try err.print("ladybug scaffold: '{s}' is not JSON: {t}\n", .{ o.machine, e });
            return 3;
        };
        if (v == .object) {
            if (o.arch.len == 0) if (str(v.object.get("arch"))) |x| {
                plan.arch = x;
            };
            if (o.cpu.len == 0) if (str(v.object.get("cpu"))) |x| {
                plan.cpu = x;
            };
        }
    }
    if (o.cpu.len > 0) plan.cpu = o.cpu;
    if (plan.cpu.len == 0) if (device) |*dv| if (dv.ladybugCpu()) |c| {
        plan.cpu = c;
        try plan.note("cpu {s}: the SVD's <cpu> ({s})", .{ c, dv.cpu.?.name });
    };
    if (o.arch.len > 0) plan.arch = o.arch;
    if (plan.arch.len == 0) {
        if (mArchOf(plan.cpu)) |m| {
            plan.arch = m;
        } else if (elf_arch) |ea| {
            plan.arch = switch (ea) {
                .arm => "armv7m",
                .aarch64 => "armv8a",
                .mips => "mips32r2",
                .mipsel => "mips32r2el",
                .riscv32 => "rv32imac",
                .riscv64 => "rv64imac",
                .xtensa => "xtensa",
                .x86 => "x86_64",
            };
            if (ea == .arm) {
                // An ARM ELF: the M profile if its entry is Thumb and a
                // vector table leads its first segment.
                const im = image.?;
                const first = if (im.segments.len > 0) im.segments[0].data else &.{};
                if (im.entry & 1 == 0 or vectorTable(first) == null) {
                    plan.arch = "armv7a";
                    try plan.note("arch armv7a: an ARM ELF without a Cortex-M vector table; give --arch if it is the M profile", .{});
                } else try plan.note("arch armv7m: an ARM ELF whose first segment is a Cortex-M vector table", .{});
            } else try plan.note("arch {s}: the ELF's machine", .{plan.arch});
        } else if (vectorTable(bytes) != null or device != null) {
            plan.arch = "armv7m";
            try plan.note("arch armv7m: a raw image that starts with a Cortex-M vector table", .{});
        } else {
            try err.print("ladybug scaffold: cannot tell what '{s}' runs on (a raw image with no Cortex-M vector table); give --arch\n", .{o.image});
            return 2;
        }
    }
    if (plan.cpu.len == 0) {
        plan.cpu = if (std.mem.eql(u8, plan.arch, "armv6m")) "cortex-m0" else if (std.mem.eql(u8, plan.arch, "armv7m")) "cortex-m4" else if (std.mem.eql(u8, plan.arch, "armv8m.main")) "cortex-m33" else if (std.mem.eql(u8, plan.arch, "armv8m.base")) "cortex-m23" else if (std.mem.eql(u8, plan.arch, "armv8.1m.main")) "cortex-m55" else if (std.mem.startsWith(u8, plan.arch, "rv32")) "rv32" else if (std.mem.startsWith(u8, plan.arch, "rv64")) "rv64" else if (std.mem.startsWith(u8, plan.arch, "mips")) "24kc" else if (std.mem.eql(u8, plan.arch, "armv8a")) "cortex-a57" else if (std.mem.eql(u8, plan.arch, "armv7a")) "cortex-a15" else if (std.mem.eql(u8, plan.arch, "xtensa")) "dc233c" else "qemu64";
        try plan.note("cpu {s}: the default for {s}{s}", .{ plan.cpu, plan.arch, if (std.mem.eql(u8, plan.cpu, "cortex-m4")) " (a superset of the M3: DSP and an FPU); give --cpu or --svd" else "; give --cpu" });
    }

    // The memory map.
    if (o.machine.len == 0) {
        if (isMArch(plan.arch)) {
            if (image) |im| {
                var sp: ?u32 = null;
                for (im.segments) |s| if (vectorTable(s.data)) |vt| {
                    if (vt.reset | 1 == im.entry | 1) {
                        sp = vt.sp;
                        plan.vector_table = s.addr;
                        break;
                    }
                };
                if (plan.vector_table == null) if (im.segments.len > 0) if (vectorTable(im.segments[0].data)) |vt| {
                    sp = vt.sp;
                    plan.vector_table = im.segments[0].addr;
                };
                const mm = cortexMMap(im.segments, sp);
                plan.flash = mm.flash;
                plan.ram = mm.ram;
                plan.extra = mm.extra;
                try plan.note("memory: flash and RAM from the ELF's segments{s}, sizes rounded up to a power of two: check them against the part's datasheet", .{if (sp != null) " and the initial stack pointer" else ""});
            } else {
                // A raw image: where the vector table puts it.
                const vt = vectorTable(bytes) orelse {
                    try err.print("ladybug scaffold: '{s}' does not start with a Cortex-M vector table\n", .{o.image});
                    return 3;
                };
                const regions = [_]basefind.Region{
                    .{ .base = 0x0800_0000, .size = 0x0100_0000, .ram = false, .load = true },
                    .{ .base = 0x0000_0000, .size = 0x0100_0000, .ram = false },
                    .{ .base = 0x1000_0000, .size = 0x0100_0000, .ram = false },
                    .{ .base = 0x0040_0000, .size = 0x0040_0000, .ram = false },
                    .{ .base = 0x2000_0000, .size = 0x0100_0000, .ram = true },
                };
                const r = try basefind.find(gpa, bytes, .thumb, &regions);
                const base = r.base orelse blk: {
                    const t = r.top();
                    const guess: u64 = if (t.len > 0) t[0].base else 0;
                    try plan.note("base 0x{x:0>8}: the base finder had no clear winner; give the right one in machine.json's flash region", .{guess});
                    break :blk guess;
                };
                var why: Io.Writer.Allocating = .init(a);
                try r.explain(&why.writer);
                try plan.note("base 0x{x:0>8}: M17's base finder {s}", .{ base, why.written() });
                plan.flash = .{ .base = base, .size = pow2Ceil(bytes.len, 0x1_0000) };
                plan.vector_table = base;
                const rb: u64 = if (vt.sp >= 0x2000_0000 and vt.sp < 0x2100_0000) 0x2000_0000 else (vt.sp - 1) & ~@as(u64, 0xffff);
                plan.ram = .{ .base = rb, .size = pow2Ceil(vt.sp - rb, 0x4000) };
                try plan.note("RAM 0x{x:0>8}, {d} KiB: up to the initial stack pointer 0x{x:0>8}", .{ rb, plan.ram.?.size / 1024, vt.sp });
            }
        } else {
            const im = image orelse {
                try err.print("ladybug scaffold: a raw image for {s} needs a machine file to start from (--machine): only a Cortex-M one carries its own layout\n", .{plan.arch});
                return 2;
            };
            const mips = std.mem.startsWith(u8, plan.arch, "mips");
            var rt: [2]Region = undefined;
            const nrt = if (mips) 0 else runtimeRam(bytes, &rt);
            plan.entry = im.entry;
            if (nrt > 0) {
                // A firmware that runs from flash: its load image is
                // ROM, its RAM is where .data, .bss and the stack go.
                var lo: u64 = std.math.maxInt(u64);
                var hi: u64 = 0;
                for (im.segments) |s| {
                    lo = @min(lo, s.addr);
                    hi = @max(hi, s.addr + s.data.len);
                }
                const fb = lo & ~@as(u64, 0xffff);
                plan.flash = .{ .base = fb, .size = pow2Ceil(hi - fb, 0x1_0000) };
                plan.ram = rt[0];
                if (nrt > 1) plan.extra_ram = rt[1];
                try plan.note("memory: flash (ROM) 0x{x:0>8}, {d} KiB, from the segments' load addresses; RAM 0x{x:0>8}, {d} KiB, from where .data, .bss and the stack run (the ELF's sections){s}; sizes rounded up to a power of two: check them against the part's datasheet", .{ fb, plan.flash.?.size / 1024, rt[0].base, rt[0].size / 1024, if (nrt > 1) ", and a second RAM region (ram2)" else "" });
            } else {
                plan.ram = coverAll(im.segments, mips);
                try plan.note("memory: one RAM region over the ELF's segments ({s})", .{if (mips) "physical addresses" else "1 MiB granularity"});
            }
            try plan.note("devices: a real board's UART, timer and interrupt controller are not here: start from a machine in machines/ if one is close (`grep -l` its UART's base address){s}", .{if (std.mem.startsWith(u8, plan.arch, "rv")) "; a RISC-V part's mtime and timer interrupt are its CLINT: \"interrupt_controller\": {\"kind\": \"clint\", \"base\": ...} and \"timebase\" (docs/machine-file.md, \"RISC-V\")" else ""});
        }
    }

    // The report: one Lua model per unmodelled window.
    var report_parsed: ?std.json.Parsed(Value) = null;
    defer if (report_parsed) |*p| p.deinit();
    if (o.report.len > 0) {
        const text = (try readFile(a, io, o.report, 256 << 20, "report", err)) orelse return 3;
        report_parsed = std.json.parseFromSlice(Value, gpa, text, .{}) catch |e| {
            try err.print("ladybug scaffold: '{s}' is not a JSON report: {t}\n", .{ o.report, e });
            return 3;
        };
        const schema = str(report_parsed.?.value.object.get("schema")) orelse "";
        if (!std.mem.startsWith(u8, schema, "ladybug.mmio-report/")) {
            try err.print("ladybug scaffold: '{s}' is not an emu --mmio-report file (schema '{s}')\n", .{ o.report, schema });
            return 3;
        }
    }

    // The machine: an existing one to extend, or a new one.
    var machine_obj: std.json.ObjectMap = undefined;
    var existing: std.ArrayList(Region) = .empty;
    if (o.machine.len > 0) {
        const text = (try readFile(a, io, o.machine, 1 << 20, "machine file", err)) orelse return 3;
        const v = std.json.parseFromSliceLeaky(Value, a, text, .{}) catch |e| {
            try err.print("ladybug scaffold: '{s}' is not JSON: {t}\n", .{ o.machine, e });
            return 3;
        };
        if (v != .object) return 3;
        machine_obj = v.object;
        try absolutise(a, io, &machine_obj, o.machine);
        if (machine_obj.get("peripherals")) |ps| if (ps == .array) for (ps.array.items) |p| {
            if (p != .object) continue;
            const b = parseHex(p.object.get("base")) orelse continue;
            try existing.append(a, .{ .base = b, .size = parseHex(p.object.get("size")) orelse 0x1000 });
        };
        if (machine_obj.get("memory")) |ms| if (ms == .array) for (ms.array.items) |mr| {
            if (mr != .object) continue;
            const b = parseHex(mr.object.get("base")) orelse continue;
            try existing.append(a, .{ .base = b, .size = parseHex(mr.object.get("size")) orelse 0 });
        };
        try plan.note("extending {s}: its relative paths made absolute, so the copy works from {s}", .{ o.machine, o.out });
    } else {
        machine_obj = .empty;
        const name = if (device) |*dv| dv.name else std.fs.path.stem(o.image);
        try machine_obj.put(a, "name", .{ .string = name });
        try machine_obj.put(a, "description", .{ .string = try std.fmt.allocPrint(a, "Written by `ladybug scaffold` for {s}: a starting point, every value a guess (see the notes it printed).", .{std.fs.path.basename(o.image)}) });
        try machine_obj.put(a, "arch", .{ .string = plan.arch });
        try machine_obj.put(a, "cpu", .{ .string = plan.cpu });
        var mem: std.json.Array = .init(a);
        if (plan.flash) |f| {
            var r: std.json.ObjectMap = .empty;
            try r.put(a, "name", .{ .string = "flash" });
            try r.put(a, "kind", .{ .string = "rom" });
            try r.put(a, "base", try hexStr(a, f.base));
            try r.put(a, "size", try hexStr(a, f.size));
            try mem.append(.{ .object = r });
            if (f.base == 0x0800_0000) {
                // STM32: the boot alias of flash at 0.
                var al: std.json.ObjectMap = .empty;
                try al.put(a, "name", .{ .string = "flash_alias" });
                try al.put(a, "kind", .{ .string = "alias" });
                try al.put(a, "base", .{ .string = "0x00000000" });
                try al.put(a, "size", try hexStr(a, f.size));
                try al.put(a, "target", .{ .string = "0x08000000" });
                try mem.append(.{ .object = al });
                try plan.note("flash at 0x08000000 aliased at 0 (an STM32's boot alias): remove it if this is not an STM32", .{});
            }
        }
        if (plan.ram) |rr| {
            var r: std.json.ObjectMap = .empty;
            try r.put(a, "name", .{ .string = "ram" });
            try r.put(a, "kind", .{ .string = "ram" });
            try r.put(a, "base", try hexStr(a, rr.base));
            try r.put(a, "size", try hexStr(a, rr.size));
            try mem.append(.{ .object = r });
        }
        if (plan.extra_ram) |rr| {
            var r: std.json.ObjectMap = .empty;
            try r.put(a, "name", .{ .string = "ram2" });
            try r.put(a, "kind", .{ .string = "ram" });
            try r.put(a, "base", try hexStr(a, rr.base));
            try r.put(a, "size", try hexStr(a, rr.size));
            try mem.append(.{ .object = r });
        }
        for (plan.extra, 0..) |ex, k| if (ex) |e| {
            var r: std.json.ObjectMap = .empty;
            try r.put(a, "name", .{ .string = try std.fmt.allocPrint(a, "rom{d}", .{k + 1}) });
            try r.put(a, "kind", .{ .string = "rom" });
            try r.put(a, "base", try hexStr(a, e.base));
            try r.put(a, "size", try hexStr(a, e.size));
            try mem.append(.{ .object = r });
            try plan.note("rom{d} at 0x{x:0>8}: a segment far from flash (configuration words, an nRF's UICR?): a small ROM of its own", .{ k + 1, e.base });
        };
        try machine_obj.put(a, "memory", .{ .array = mem });
        try machine_obj.put(a, "flash", .{ .string = if (plan.flash != null) "flash" else "ram" });
        if (plan.vector_table) |vt| try machine_obj.put(a, "vector_table", try hexStr(a, vt));
        if (isMArch(plan.arch)) if (device) |*dv| if (dv.cpu) |c| if (c.nvic_prio_bits) |n| try machine_obj.put(a, "nvic_prio_bits", .{ .integer = n });
        try machine_obj.put(a, "peripherals", .{ .array = .init(a) });
        try machine_obj.put(a, "unmapped", .{ .string = "log" });
        try plan.note("\"unmapped\": \"log\": an access to nothing reads 0 and is logged; run `ladybug emu -M machine.json --mmio-report r.json IMAGE` to see them", .{});
    }

    // The devices from the report.
    const PluginOut = struct { file: []const u8, name: []const u8, svd_name: ?[]const u8, base: u64, size: u64, regs: usize, text: []const u8 };
    var plugins: std.ArrayList(PluginOut) = .empty;
    if (report_parsed) |rp| {
        const root = rp.value.object;
        const windows = if (root.get("windows")) |w| (if (w == .array) w.array.items else &.{}) else &.{};
        const patterns = if (root.get("patterns")) |p| (if (p == .array) p.array.items else &.{}) else &.{};
        var used: std.StringHashMapUnmanaged(void) = .empty;
        for (windows) |wv| {
            if (wv != .object) continue;
            const w = wv.object;
            if (w.get("modelled")) |m| if (m == .bool and m.bool) continue;
            const base = parseHex(w.get("base")) orelse continue;
            var size = parseHex(w.get("size")) orelse 0x1000;
            const regs_v = if (w.get("registers")) |r| (if (r == .array) r.array.items else &.{}) else &.{};
            if (regs_v.len == 0) continue;
            var overlap = false;
            for (existing.items) |e| overlap = overlap or (base < e.base + e.size and e.base < base + size);
            if (overlap) {
                try plan.note("0x{x:0>8}: the report saw it unmodelled, but the machine maps something there now; skipped", .{base});
                continue;
            }
            // Its name: the SVD's (the report's, or ours), else its address.
            var svd_name = str(w.get("svd_peripheral"));
            var irq: ?u32 = null;
            if (device) |*dv| if (dv.find(base)) |h| {
                svd_name = h.peripheral.name;
                if (h.peripheral.base == base) size = h.peripheral.size;
                if (h.peripheral.interrupts.len > 0) irq = h.peripheral.interrupts[0].value;
            };
            var nb: [64]u8 = undefined;
            const ident0 = if (svd_name) |n| identifier(&nb, n) else try std.fmt.bufPrint(&nb, "dev_{x:0>8}", .{base});
            var ident = try std.fmt.allocPrint(a, "periph_{s}", .{ident0});
            var k: u32 = 2;
            while (used.contains(ident)) : (k += 1) ident = try std.fmt.allocPrint(a, "periph_{s}_{d}", .{ ident0, k });
            try used.put(a, ident, {});

            var regs: std.ArrayList(RegPlan) = .empty;
            for (regs_v) |rv| {
                if (rv != .object) continue;
                const r = rv.object;
                const addr = parseHex(r.get("address")) orelse continue;
                const sg = if (r.get("suggest")) |s| (if (s == .object) s.object else null) else null;
                const sites = if (r.get("sites")) |s| (if (s == .array) s.array.items else &.{}) else &.{};
                const first_site = if (sites.len > 0 and sites[0] == .object) (str(sites[0].object.get("symbol")) orelse str(sites[0].object.get("pc"))) else null;
                try regs.append(a, .{
                    .offset = (addr - base) & ~@as(u64, 3),
                    .name = str(r.get("name")),
                    .rw = if (sg) |s| std.mem.eql(u8, str(s.get("model")) orelse "rw", "rw") else true,
                    .value = if (sg) |s| parseHex(s.get("value")) orelse 0 else 0,
                    .set_bits = if (sg) |s| parseHex(s.get("set_bits")) orelse 0 else 0,
                    .clear_bits = if (sg) |s| parseHex(s.get("clear_bits")) orelse 0 else 0,
                    .why = if (sg) |s| str(s.get("why")) orelse "" else "",
                    .reads = if (r.get("reads")) |x| (if (x == .integer) @intCast(x.integer) else 0) else 0,
                    .writes = if (r.get("writes")) |x| (if (x == .integer) @intCast(x.integer) else 0) else 0,
                    .site = first_site,
                });
            }
            // Two registers on one word (a byte access, a bit-band word)
            // become one: the first wins.
            var dedup: std.ArrayList(RegPlan) = .empty;
            for (regs.items) |r| {
                var dup = false;
                for (dedup.items) |d| dup = dup or d.offset == r.offset;
                if (!dup) try dedup.append(a, r);
            }
            var polls: std.ArrayList([]const u8) = .empty;
            for (patterns) |pv| {
                if (pv != .object) continue;
                const pa = parseHex(pv.object.get("address")) orelse continue;
                if (pa < base or pa >= base + size) continue;
                if (str(pv.object.get("summary"))) |s| try polls.append(a, s);
            }
            var lua: Io.Writer.Allocating = .init(a);
            var title_buf: [96]u8 = undefined;
            const title = if (svd_name) |n| n else std.fmt.bufPrint(&title_buf, "the device", .{}) catch "the device";
            try writeLua(&lua.writer, ident, title, base, o.report, dedup.items, polls.items);
            try plugins.append(a, .{ .file = try std.fmt.allocPrint(a, "{s}.lua", .{ident}), .name = ident, .svd_name = svd_name, .base = base, .size = size, .regs = dedup.items.len, .text = lua.written() });

            var p: std.json.ObjectMap = .empty;
            try p.put(a, "name", .{ .string = if (svd_name) |n| try a.dupe(u8, identifier(&nb, n)) else ident });
            try p.put(a, "plugin", .{ .string = try std.fmt.allocPrint(a, "{s}.lua", .{ident}) });
            try p.put(a, "model", .{ .string = ident });
            try p.put(a, "base", try hexStr(a, base));
            try p.put(a, "size", try hexStr(a, size));
            if (irq) |n| try p.put(a, "irq", .{ .integer = n });
            const ps = machine_obj.getPtr("peripherals") orelse blk: {
                try machine_obj.put(a, "peripherals", .{ .array = .init(a) });
                break :blk machine_obj.getPtr("peripherals").?;
            };
            if (ps.* == .array) try ps.array.append(.{ .object = p });
            if (svd_name == null) try plan.note("0x{x:0>8}: no SVD name; a 4 KiB window at its page", .{base});
        }
        if (plugins.items.len == 0) try plan.note("the report has no unmodelled device the machine does not map", .{});
    } else try plan.note("no --report: no device models; run emu --mmio-report with this machine, then scaffold --machine {s}/machine.json --report", .{o.out});

    // Write it all.
    Io.Dir.cwd().createDirPath(io, o.out) catch |e| {
        try err.print("ladybug scaffold: cannot create '{s}': {t}\n", .{ o.out, e });
        return 3;
    };
    const machine_path = try std.fs.path.join(a, &.{ o.out, "machine.json" });
    var mtext: Io.Writer.Allocating = .init(a);
    try Stringify.value(Value{ .object = machine_obj }, .{ .whitespace = .indent_2 }, &mtext.writer);
    try mtext.writer.writeByte('\n');
    if (!try writeNew(io, machine_path, mtext.written(), o.force, err)) return 3;
    for (plugins.items) |p| {
        const path = try std.fs.path.join(a, &.{ o.out, p.file });
        if (!try writeNew(io, path, p.text, o.force, err)) return 3;
    }

    if (o.json) {
        var jw: Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(agent_json.schema.scaffold);
        try jw.objectField("exit_code");
        try jw.write(0);
        try jw.objectField("out");
        try jw.write(o.out);
        try jw.objectField("machine");
        try jw.write(machine_path);
        try jw.objectField("arch");
        try jw.write(plan.arch);
        try jw.objectField("cpu");
        try jw.write(plan.cpu);
        inline for (.{ "flash", "ram" }) |f| {
            try jw.objectField(f);
            if (@field(plan, f)) |r| {
                try jw.beginObject();
                try jw.objectField("base");
                try agent_json.hex(&jw, r.base);
                try jw.objectField("size");
                try agent_json.hex(&jw, r.size);
                try jw.endObject();
            } else try jw.write(null);
        }
        try jw.objectField("vector_table");
        try agent_json.hexOpt(&jw, plan.vector_table);
        try jw.objectField("plugins");
        try jw.beginArray();
        for (plugins.items) |p| {
            try jw.beginObject();
            try jw.objectField("file");
            try jw.write(try std.fs.path.join(a, &.{ o.out, p.file }));
            try jw.objectField("peripheral");
            try jw.write(p.svd_name);
            try jw.objectField("base");
            try agent_json.hex(&jw, p.base);
            try jw.objectField("size");
            try agent_json.hex(&jw, p.size);
            try jw.objectField("registers");
            try jw.write(p.regs);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("notes");
        try jw.write(plan.notes.items);
        try jw.endObject();
        try out.writeByte('\n');
    } else {
        try out.print("scaffold: {s} ({s}, {s})\n", .{ machine_path, plan.arch, plan.cpu });
        for (plugins.items) |p| try out.print("  {s}/{s}: {s} at 0x{x:0>8}, {d} register(s)\n", .{ o.out, p.file, p.svd_name orelse "a device", p.base, p.regs });
        for (plan.notes.items) |n| try out.print("note: {s}\n", .{n});
    }
    return 0;
}

/// Write `path` unless it exists (and not `force`).
fn writeNew(io: Io, path: []const u8, data: []const u8, force: bool, err: *Io.Writer) !bool {
    if (!force) {
        if (Io.Dir.cwd().access(io, path, .{})) |_| {
            try err.print("ladybug scaffold: '{s}' exists (--force to overwrite)\n", .{path});
            return false;
        } else |_| {}
    }
    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data }) catch |e| {
        try err.print("ladybug scaffold: cannot write '{s}': {t}\n", .{ path, e });
        return false;
    };
    return true;
}

/// A machine file's relative paths (a plugin named by a path, `bios`,
/// `initrd`, `dtb`) made absolute against its directory, so a copy works
/// elsewhere.
fn absolutise(a: Allocator, io: Io, m: *std.json.ObjectMap, machine_path: []const u8) !void {
    const dir_rel = std.fs.path.dirname(machine_path) orelse ".";
    const dir = Io.Dir.cwd().realPathFileAlloc(io, dir_rel, a) catch try a.dupe(u8, dir_rel);
    inline for (.{ "bios", "initrd", "dtb" }) |f| if (m.getPtr(f)) |v| if (v.* == .string and !std.fs.path.isAbsolute(v.string)) {
        v.* = .{ .string = try std.fs.path.join(a, &.{ dir, v.string }) };
    };
    if (m.get("peripherals")) |ps| if (ps == .array) for (ps.array.items) |*p| {
        if (p.* != .object) continue;
        const pl = p.object.getPtr("plugin") orelse continue;
        if (pl.* != .string) continue;
        const s = pl.string;
        const is_path = std.mem.indexOfScalar(u8, s, '/') != null or std.mem.endsWith(u8, s, ".lua") or std.mem.endsWith(u8, s, ".so");
        if (is_path and !std.fs.path.isAbsolute(s)) pl.* = .{ .string = try std.fs.path.join(a, &.{ dir, s }) };
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "scaffold's arguments" {
    var bad: []const u8 = "";
    const o = try parseArgs(&.{ "fw.elf", "--out", "d", "--svd", "x.svd", "--report", "r.json", "--json", "--force" }, &bad);
    try testing.expectEqualStrings("fw.elf", o.image);
    try testing.expectEqualStrings("d", o.out);
    try testing.expectEqualStrings("x.svd", o.svd);
    try testing.expect(o.json and o.force);
    try testing.expectError(error.MissingOut, parseArgs(&.{"fw.elf"}, &bad));
    try testing.expectError(error.UnknownOption, parseArgs(&.{ "fw.elf", "--frob" }, &bad));
    try testing.expectEqualStrings("--frob", bad);
}

test "a Cortex-M memory map from segments and the stack pointer" {
    var vt = [_]u8{ 0x00, 0x00, 0x04, 0x20, 0x19, 0x0d, 0x00, 0x08 }; // sp 0x20040000, reset 0x08000d19
    const v = vectorTable(&vt).?;
    try testing.expectEqual(0x2004_0000, v.sp);
    const segs = [_]loader.Segment{
        .{ .addr = 0x0800_0000, .data = &vt },
        .{ .addr = 0x0800_6010, .data = &([_]u8{0} ** 0x104) },
        .{ .addr = 0x2000_0104, .data = &.{}, .zero_len = 10612 },
    };
    const mm = cortexMMap(&segs, v.sp);
    try testing.expectEqual(0x0800_0000, mm.flash.?.base);
    try testing.expectEqual(0x1_0000, mm.flash.?.size);
    try testing.expectEqual(0x2000_0000, mm.ram.?.base);
    try testing.expectEqual(0x4_0000, mm.ram.?.size);
    // Not a vector table: an even reset handler, a stack outside RAM.
    try testing.expect(vectorTable(&[_]u8{ 0, 0, 4, 0x20, 0x18, 0x0d, 0, 8 }) == null);
    try testing.expect(vectorTable(&[_]u8{ 0, 0, 0, 0x60, 0x19, 0x0d, 0, 8 }) == null);
    try testing.expectEqual(0x8_0000, pow2Ceil(0x7_0001, 0x1_0000));
    try testing.expectEqualStrings("armv6m", mArchOf("cortex-m0+").?);
    // A far segment (an nRF's UICR) is a ROM of its own, not part of flash.
    const nrf = [_]loader.Segment{
        .{ .addr = 0, .data = &([_]u8{0} ** 0x386d4) },
        .{ .addr = 0x1000_10c0, .data = &([_]u8{0} ** 28) },
    };
    const nm = cortexMMap(&nrf, null);
    try testing.expectEqual(0x4_0000, nm.flash.?.size);
    try testing.expectEqual(0x1000_1000, nm.extra[0].?.base);
    try testing.expectEqual(0x1000, nm.extra[0].?.size);
    // MIPS KSEG0 to physical.
    const ms = [_]loader.Segment{.{ .addr = 0x8010_0000, .data = &vt }};
    try testing.expectEqual(0x10_0000, coverAll(&ms, true).?.base);
}

test "runtimeRam: .data copied from flash and a .bss no PT_LOAD covers are RAM" {
    // An ELF32 shaped like freedom-e-sdk's FE310 link: text at 0x20400000,
    // .data at 0x80000000 loaded at 0x2040c764, .bss/.stack at 0x80000178.
    var b = [_]u8{0} ** 0x200;
    @memcpy(b[0..4], "\x7fELF");
    b[4] = 1;
    b[5] = 1;
    const put = struct {
        fn f(buf: []u8, off: usize, v: u32) void {
            std.mem.writeInt(u32, buf[off..][0..4], v, .little);
        }
        fn h(buf: []u8, off: usize, v: u16) void {
            std.mem.writeInt(u16, buf[off..][0..2], v, .little);
        }
    };
    put.f(&b, 0x1c, 0x40); // phoff
    put.f(&b, 0x20, 0x100); // shoff
    put.h(&b, 0x2a, 32);
    put.h(&b, 0x2c, 2);
    put.h(&b, 0x2e, 40);
    put.h(&b, 0x30, 3);
    // PT_LOAD text, PT_LOAD data (vaddr != paddr)
    for ([_][3]u32{ .{ 0x2040_0000, 0x2040_0000, 0xc764 }, .{ 0x8000_0000, 0x2040_c764, 0x178 } }, 0..) |ph, k| {
        const p = 0x40 + k * 32;
        put.f(&b, p, 1);
        put.f(&b, p + 8, ph[0]);
        put.f(&b, p + 0xc, ph[1]);
        put.f(&b, p + 0x14, ph[2]);
    }
    // sections: .text (covered), .data (covered by its PT_LOAD's vaddr), .bss (not)
    for ([_][2]u32{ .{ 0x2040_0000, 0xc764 }, .{ 0x8000_0000, 0x178 }, .{ 0x8000_0178, 0xa00 } }, 0..) |sh, k| {
        const s = 0x100 + k * 40;
        put.f(&b, s + 8, 2); // SHF_ALLOC
        put.f(&b, s + 0xc, sh[0]);
        put.f(&b, s + 0x14, sh[1]);
    }
    var out: [2]Region = undefined;
    try testing.expectEqual(1, runtimeRam(&b, &out));
    try testing.expectEqual(0x8000_0000, out[0].base);
    try testing.expectEqual(0x4000, out[0].size);
    // A RAM-loaded image (vaddr == paddr, every section covered): none.
    put.f(&b, 0x40 + 32 + 0xc, 0x8000_0000);
    put.f(&b, 0x40 + 32 + 0x14, 0xb78);
    try testing.expectEqual(0, runtimeRam(&b, &out));
}

test "the Lua model holds a poll's bits and keeps rw registers" {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const regs = [_]RegPlan{
        .{ .offset = 0, .name = "CR", .rw = false, .value = 0x20000, .set_bits = 0x20000, .clear_bits = 0, .why = "polled", .reads = 9, .writes = 1, .site = "HAL_RCC_OscConfig+0x5a" },
        .{ .offset = 8, .name = "CFGR", .rw = true, .value = 0, .set_bits = 0, .clear_bits = 0, .why = "storage", .reads = 2, .writes = 1, .site = null },
    };
    try writeLua(&out.writer, "periph_rcc", "RCC", 0x4002_3800, "r.json", &regs, &.{"waits for bit 17"});
    const t = out.written();
    try testing.expect(std.mem.indexOf(u8, t, "[0x000] = { name = \"CR\", reset = 0x00020000, rw = false },") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  [0x000] = 0x00020000, -- guess\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "[0x008] = { name = \"CFGR\", reset = 0x00000000, rw = true },") != null);
    try testing.expect(std.mem.indexOf(u8, t, "return { name = \"periph_rcc\", models = { [\"periph_rcc\"] = m } }") != null);
    try testing.expect(std.mem.indexOf(u8, t, "--   waits for bit 17") != null);
}
