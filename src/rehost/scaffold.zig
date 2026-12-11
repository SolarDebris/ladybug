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
//!     finder (src/analysis/basefind.zig);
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
//!
//! A new machine (no `--machine`) of a family the model library knows gets
//! every library model of the family at once (PLAN.md M32 RE-4: the
//! RP2040 took a round per device, one stuck poll each), or with
//! `--triage` the ones triage's static device map says the code touches.
//! Each peripheral says how it got there -- `"wired": "reach"` (a run's
//! report saw it), `"family"` or `"triage"` -- so a reader can prune. A
//! model nothing touches costs nothing at run time: it is code that never
//! runs and a window nothing reads.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Stringify = std.json.Stringify;

const loader = @import("../core/loader.zig");
const formats = @import("../core/image_formats.zig");
const basefind = @import("../analysis/basefind.zig");
const svd = @import("../analysis/svd.zig");
const agent_json = @import("../frontend/agent_json.zig");
const modellib = @import("modellib.zig");
const machine_file = @import("../core/machine_file.zig");
const triage = @import("../analysis/triage.zig");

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
    \\      --family F         the part's family for the model library
    \\                         (stm32f4, stm32g4, nrf51, esp32c3, fe310, ...;
    \\                         default: the SVD's device, else the image's
    \\                         strings)
    \\      --library DIR      the model library (default: plugins/lib)
    \\      --no-library       a stub for every device, no library models
    \\      --triage           a new machine gets the family's library models
    \\                         that `ladybug triage`'s static device map says
    \\                         the code touches, not all of them
    \\      --reached-only     a new machine gets no library models but the
    \\                         report's: only the devices a run reached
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
    family: []const u8 = "",
    library: []const u8 = "",
    no_library: bool = false,
    /// A new machine's family models: those triage's device map names.
    triage: bool = false,
    /// A new machine's library models: the report's only (before RE-4).
    reached_only: bool = false,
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
        const fields = .{ .{ "--out", "out" }, .{ "--report", "report" }, .{ "--svd", "svd" }, .{ "--machine", "machine" }, .{ "-M", "machine" }, .{ "--arch", "arch" }, .{ "--cpu", "cpu" }, .{ "--family", "family" }, .{ "--library", "library" } };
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
        } else if (std.mem.eql(u8, a, "--no-library")) {
            o.no_library = true;
        } else if (std.mem.eql(u8, a, "--triage")) {
            o.triage = true;
        } else if (std.mem.eql(u8, a, "--reached-only")) {
            o.reached_only = true;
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
        .{ "cortex-m0", "armv6m" },         .{ "cortex-m0+", "armv6m" },      .{ "cortex-m0plus", "armv6m" },
        .{ "cortex-m1", "armv6m" },         .{ "cortex-m3", "armv7m" },       .{ "cortex-m4", "armv7m" },
        .{ "cortex-m7", "armv7m" },         .{ "cortex-m23", "armv8m.base" }, .{ "cortex-m33", "armv8m.main" },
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
/// A vector table inside a segment, past something else at its start (an
/// RP2040's 256-byte boot2): the first VTOR-aligned (128-byte) offset in the
/// first 4 KiB whose SP is plausible and whose reset, NMI and HardFault
/// vectors are Thumb addresses in the segment.
pub fn vectorTableWithin(addr: u64, bytes: []const u8) ?struct { at: u64, sp: u32, reset: u32 } {
    var off: usize = 0x80;
    while (off + 16 <= @min(bytes.len, 0x1000)) : (off += 0x80) {
        const vt = vectorTable(bytes[off..]) orelse continue;
        var ok = true;
        for (1..4) |i| {
            const v = std.mem.readInt(u32, bytes[off + 4 * i ..][0..4], .little);
            ok = ok and v & 1 == 1 and v - 1 >= addr and v - 1 < addr + bytes.len;
        }
        if (ok) return .{ .at = addr + off, .sp = vt.sp, .reset = vt.reset };
    }
    return null;
}

pub fn vectorTable(bytes: []const u8) ?struct { sp: u32, reset: u32 } {
    if (bytes.len < 8) return null;
    // The core loads SP with its low two bits clear (ARMv7-M B1.5.5): a
    // table that gives 0x2001ffff (the P2IM CNC's) is still a vector table.
    const sp = std.mem.readInt(u32, bytes[0..4], .little) & ~@as(u32, 3);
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

/// Text from outside (an SVD's names, a report's sentences, a path) put into
/// the generated Lua, the one way it goes in (PLAN.md M32 BUG-5: an SVD
/// name with a quote or a newline wrote Lua of its own). `.string` writes a
/// quoted string literal, escaped; `.comment` writes text that stays inside
/// the `--` comment it is in: a line break or other control byte becomes a
/// space.
const LuaText = struct {
    s: []const u8,
    as: enum { string, comment },

    pub fn format(self: LuaText, w: *Io.Writer) Io.Writer.Error!void {
        if (self.as == .comment) {
            for (self.s) |c| try w.writeByte(if (c < 0x20 or c == 0x7f) ' ' else c);
            return;
        }
        try w.writeByte('"');
        for (self.s) |c| switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => if (c < 0x20 or c == 0x7f) try w.print("\\{d:0>3}", .{c}) else try w.writeByte(c),
        };
        try w.writeByte('"');
    }
};

fn luaString(s: []const u8) LuaText {
    return .{ .s = s, .as = .string };
}

fn luaComment(s: []const u8) LuaText {
    return .{ .s = s, .as = .comment };
}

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
        \\-- {f}.lua: a starting model for {f} at 0x{x:0>8}, written by
        \\-- `ladybug scaffold` from {f}.
        \\--
        \\-- GUESSES. Every value below comes from one run: what the firmware
        \\-- wrote, what it read back, and which bits its poll loops test (M10f's
        \\-- inference). Check each against the reference manual, then replace
        \\-- this with a real model (docs/plugins.md); `ladybug emu
        \\-- --mmio-report` again shows what the firmware does with it.
        \\
    , .{ luaComment(name), luaComment(title), base, luaComment(source) });
    if (polls.len > 0) {
        try w.writeAll("--\n-- What the report saw:\n");
        for (polls) |p| try w.print("--   {f}\n", .{luaComment(p)});
    }
    try w.writeAll(
        \\
        \\-- offset = { name, the value it reads, rw: writes are kept }
        \\local REGS = {
        \\
    );
    for (regs) |r| {
        try w.print("  [0x{x:0>3}] = {{ name = {f}, reset = 0x{x:0>8}, rw = {s} }},", .{ r.offset, luaString(r.name orelse "?"), r.value, if (r.rw) "true" else "false" });
        try w.print(" -- guess: {f}; read {d}, written {d}", .{ luaComment(r.why), r.reads, r.writes });
        if (r.site) |s| try w.print(" ({f})", .{luaComment(s)});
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
        \\return {{ name = {f}, models = {{ [{f}] = m }} }}
        \\
    , .{ luaString(name), luaString(name) });
}

// -- the command ------------------------------------------------------------------

const Plan = struct {
    arena: Allocator,
    notes: std.ArrayList([]const u8) = .empty,
    arch: []const u8 = "",
    cpu: []const u8 = "",
    /// The part's core has no FPU (`"fpu": "none"`).
    fpu_none: bool = false,
    flash: ?Region = null,
    ram: ?Region = null,
    /// A second RAM cluster (a non-Cortex-M ELF's, from `runtimeRam`).
    extra_ram: ?Region = null,
    extra: [4]?Region = @splat(null),
    vector_table: ?u64 = null,
    entry: ?u64 = null,
    /// A family's memory map from the library (an image whose segments do
    /// not say where its RAM is: the FE310's DTIM).
    family_memory: ?Value = null,
    /// The family's machine-file keys (`"machine"`: the RP2040's `cpus`
    /// and the boot ROM's `vector_table`), over what the image says.
    family_machine: ?Value = null,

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

const PluginOut = struct {
    /// The Lua file written, or (a library model) the library's plugin; null
    /// for machine-file keys (an interrupt controller).
    file: ?[]const u8,
    name: []const u8,
    svd_name: ?[]const u8,
    base: u64,
    size: u64,
    regs: usize,
    /// A stub's text, to write; null for a library model.
    text: ?[]const u8,
    library: ?*const modellib.Model = null,
    by: []const u8 = "",
    /// How it got into the machine (the peripheral's `"wired"`): "reach"
    /// (a run's report saw it), "family" or "triage" (PLAN.md M32 RE-4).
    wired: []const u8 = "reach",
};

/// What the report loop adds to the machine: a library model, or a stub.
const Gen = struct {
    a: Allocator,
    machine: *std.json.ObjectMap,
    plugins: *std.ArrayList(PluginOut),
    plan: *Plan,
    report: []const u8,
    patterns: []const Value,
    used: std.StringHashMapUnmanaged(void) = .empty,
    placed: std.ArrayList(Region) = .empty,

    fn peripherals(self: *Gen) !*std.json.Array {
        const ps = self.machine.getPtr("peripherals") orelse blk: {
            try self.machine.put(self.a, "peripherals", .{ .array = .init(self.a) });
            break :blk self.machine.getPtr("peripherals").?;
        };
        return &ps.array;
    }

    fn uniqueName(self: *Gen, want: []const u8) ![]const u8 {
        var name = want;
        var k: u32 = 2;
        while (self.used.contains(name)) : (k += 1) name = try std.fmt.allocPrint(self.a, "{s}_{d}", .{ want, k });
        try self.used.put(self.a, name, {});
        return name;
    }

    /// Wire a library model in. False if it is machine keys the machine
    /// already has. `wired`: "reach", "family" or "triage"; the last two
    /// are summed up in one note, not a note each.
    fn library(self: *Gen, mt: modellib.Match, svd_irq: ?u32, wired: []const u8) !bool {
        const reach = std.mem.eql(u8, wired, "reach");
        const a = self.a;
        const m = mt.model;
        if (m.machine) |keys| {
            if (keys != .object) return false;
            var it = keys.object.iterator();
            var any = false;
            while (it.next()) |kv| {
                if (self.machine.get(kv.key_ptr.*) != null) continue;
                try self.machine.put(a, kv.key_ptr.*, kv.value_ptr.*);
                any = true;
            }
            if (!any) return false;
            try self.plugins.append(a, .{ .file = null, .name = m.id, .svd_name = mt.name, .base = mt.base, .size = mt.size, .regs = 0, .text = null, .library = m, .by = mt.by, .wired = wired });
            if (reach) try self.plan.note("0x{x:0>8}: library {s} (by {s}): the machine's {s}; {s}", .{ mt.base, m.id, mt.by, keyList(a, keys) catch "keys", m.covers });
            try self.placed.append(a, .{ .base = mt.base, .size = mt.size });
            return true;
        }
        var nb: [64]u8 = undefined;
        const ident = if (mt.name) |n| identifier(&nb, n) else try std.fmt.bufPrint(&nb, "dev_{x:0>8}", .{mt.base});
        const name = try self.uniqueName(try a.dupe(u8, ident));
        var p: std.json.ObjectMap = .empty;
        try p.put(a, "name", .{ .string = name });
        try p.put(a, "plugin", .{ .string = m.plugin.? });
        try p.put(a, "model", .{ .string = m.model orelse name });
        try p.put(a, "base", try hexStr(a, mt.base));
        try p.put(a, "size", try hexStr(a, mt.size));
        if (mt.irqs) |v| try p.put(a, "irqs", v) else if (mt.irq orelse svd_irq) |n| try p.put(a, "irq", .{ .integer = n });
        if (mt.args) |args| try p.put(a, "args", args);
        if (m.net) try p.put(a, "net", .{ .object = .empty });
        try p.put(a, "comment", .{ .string = try std.fmt.allocPrint(a, "model library {s} (matched by {s}): {s}. Leaves out: {s}", .{ m.id, mt.by, m.covers, m.leaves_out }) });
        try p.put(a, "wired", .{ .string = wired });
        try (try self.peripherals()).append(.{ .object = p });
        if (m.rom_writes) if (self.machine.getPtr("memory")) |mem| if (mem.* == .array) {
            // The flash controller: the image's ROM sends its stores here.
            const flash_name = str(self.machine.get("flash"));
            for (mem.array.items) |*r| {
                if (r.* != .object) continue;
                const kind = str(r.object.get("kind")) orelse continue;
                const rn = str(r.object.get("name")) orelse continue;
                if (!std.mem.eql(u8, kind, "rom")) continue;
                if (flash_name) |fname| if (!std.mem.eql(u8, fname, rn)) continue;
                if (r.object.get("writes") != null) break;
                try r.object.put(a, "writes", .{ .string = name });
                try self.plan.note("{s}: guest stores to the {s} region go to {s} (its flash controller)", .{ m.id, rn, name });
                break;
            }
        };
        try self.plugins.append(a, .{ .file = m.plugin.?, .name = name, .svd_name = mt.name, .base = mt.base, .size = mt.size, .regs = 0, .text = null, .library = m, .by = mt.by, .wired = wired });
        if (reach) try self.plan.note("0x{x:0>8} {s}: library model {s} (by {s}); leaves out {s}", .{ mt.base, mt.name orelse "", m.id, mt.by, m.leaves_out });
        try self.placed.append(a, .{ .base = mt.base, .size = mt.size });
        return true;
    }

    /// A stub over `[base, base+size)` with the report's guesses.
    fn stub(self: *Gen, svd_name: ?[]const u8, base: u64, size: u64, irq: ?u32, regs: []const RegPlan) !void {
        if (regs.len == 0) return;
        const a = self.a;
        var nb: [64]u8 = undefined;
        const ident0 = if (svd_name) |n| identifier(&nb, n) else try std.fmt.bufPrint(&nb, "dev_{x:0>8}", .{base});
        const ident = try self.uniqueName(try std.fmt.allocPrint(a, "periph_{s}", .{ident0}));
        // Two registers on one word (a byte access, a bit-band word)
        // become one: the first wins.
        var dedup: std.ArrayList(RegPlan) = .empty;
        for (regs) |r| {
            var dup = false;
            for (dedup.items) |d| dup = dup or d.offset == r.offset;
            if (!dup) try dedup.append(a, r);
        }
        var polls: std.ArrayList([]const u8) = .empty;
        for (self.patterns) |pv| {
            if (pv != .object) continue;
            const pa = parseHex(pv.object.get("address")) orelse continue;
            if (pa < base or pa >= base + size) continue;
            if (str(pv.object.get("summary"))) |s| try polls.append(a, s);
        }
        var lua: Io.Writer.Allocating = .init(a);
        const title = svd_name orelse "the device";
        try writeLua(&lua.writer, ident, title, base, self.report, dedup.items, polls.items);
        try self.plugins.append(a, .{ .file = try std.fmt.allocPrint(a, "{s}.lua", .{ident}), .name = ident, .svd_name = svd_name, .base = base, .size = size, .regs = dedup.items.len, .text = lua.written() });

        var p: std.json.ObjectMap = .empty;
        // The machine's name for it, unique among the machine's (two SVD
        // names can make one identifier, and a library model may hold it).
        try p.put(a, "name", .{ .string = if (svd_name) |n| try self.uniqueName(try a.dupe(u8, identifier(&nb, n))) else ident });
        try p.put(a, "plugin", .{ .string = try std.fmt.allocPrint(a, "{s}.lua", .{ident}) });
        try p.put(a, "model", .{ .string = ident });
        try p.put(a, "base", try hexStr(a, base));
        try p.put(a, "size", try hexStr(a, size));
        if (irq) |n| try p.put(a, "irq", .{ .integer = n });
        try p.put(a, "wired", .{ .string = "reach" });
        try (try self.peripherals()).append(.{ .object = p });
        if (svd_name == null) try self.plan.note("0x{x:0>8}: no SVD name and no library model; a stub over 0x{x}", .{ base, size });
        try self.placed.append(a, .{ .base = base, .size = size });
    }
};

/// A machine file's number (`"0x4000"`, `"2M"`, 16384).
fn sizeOf(v: ?Value) ?u64 {
    const x = v orelse return null;
    return switch (x) {
        .string => |s| machine_file.parseNumber(s),
        .integer => |i| if (i >= 0) @intCast(i) else null,
        else => null,
    };
}

/// Every instance of the family's library models, at its base, that does
/// not clash with what the machine has; with `touched` (triage's device
/// register addresses) only the instances one falls in.
fn wireFamily(gen: *Gen, lib: *const modellib.Library, family: []const u8, touched: ?[]const u64, memory: []const Region, wired: []const u8) !struct { wired: usize, untouched: usize, clashes: usize } {
    var n: usize = 0;
    var untouched: usize = 0;
    var clashes: usize = 0;
    for (lib.models) |*m| {
        if (!m.forFamily(family)) continue;
        // A model that costs time idle (a USB controller's host poll) only
        // where the code is known to touch it: by triage, or later by reach.
        if (m.idle_cost) |why| if (touched == null) {
            try gen.plan.note("{s} left out of the family's models: {s}; a run's report that sees it wires it", .{ m.id, why });
            continue;
        };
        for (m.instances) |in| {
            if (!modellib.instanceFor(in, family)) continue;
            const size = if (m.size > 0) m.size else 0x1000;
            if (touched) |t| {
                var hit = false;
                for (t) |x| hit = hit or (x >= in.base and x < in.base + size);
                if (!hit) {
                    untouched += 1;
                    continue;
                }
            }
            var clash = false;
            for (memory) |e| clash = clash or (in.base < e.base + e.size and e.base < in.base + size);
            for (gen.placed.items) |e| clash = clash or (in.base < e.base + e.size and e.base < in.base + size);
            if (clash) {
                clashes += 1;
                continue;
            }
            const mt = modellib.Match{
                .model = m,
                .base = in.base,
                .size = size,
                .name = in.name,
                .irq = in.irq,
                .irqs = in.irqs,
                .args = try modellib.mergeArgs(gen.a, m.args, in.args),
                .by = wired,
            };
            if (try gen.library(mt, null, wired)) n += 1;
        }
    }
    return .{ .wired = n, .untouched = untouched, .clashes = clashes };
}

/// The device register addresses `ladybug triage`'s static device map
/// finds in the image's code; null if it has none (an architecture it does
/// not map yet, a machine it cannot build).
fn triageAddresses(a: Allocator, gpa: Allocator, io: Io, o: Options, plan: *Plan) !?[]const u64 {
    var args: std.ArrayList([]const u8) = .empty;
    try args.appendSlice(a, &.{ o.image, "--json" });
    if (o.svd.len > 0) try args.appendSlice(a, &.{ "--svd", o.svd });
    var out: Io.Writer.Allocating = .init(a);
    var errw: Io.Writer.Allocating = .init(a);
    const rc = try triage.run(gpa, io, args.items, &out.writer, &errw.writer);
    const v = std.json.parseFromSliceLeaky(Value, a, out.written(), .{}) catch {
        try plan.note("--triage: triage exited {d} without its JSON: {s}", .{ rc, std.mem.trim(u8, errw.written(), " \n") });
        return null;
    };
    if (v != .object) return null;
    const map = v.object.get("device_map") orelse return null;
    if (map != .object) return null;
    const devs = map.object.get("devices") orelse {
        if (str(map.object.get("note"))) |why| try plan.note("--triage: {s}", .{why});
        return null;
    };
    if (devs != .array) return null;
    var addrs: std.ArrayList(u64) = .empty;
    for (devs.array.items) |d| {
        if (d != .object) continue;
        const regs = d.object.get("registers") orelse continue;
        if (regs != .array) continue;
        for (regs.array.items) |r| {
            if (r != .object) continue;
            try addrs.append(a, parseHex(r.object.get("address")) orelse continue);
        }
    }
    if (addrs.items.len == 0) return null;
    try plan.note("--triage: the static device map touches {d} device register(s) in {d} window(s)", .{ addrs.items.len, devs.array.items.len });
    return addrs.items;
}

fn keyList(a: Allocator, keys: Value) ![]const u8 {
    var out: Io.Writer.Allocating = .init(a);
    var it = keys.object.iterator();
    var first = true;
    while (it.next()) |kv| {
        if (!first) try out.writer.writeAll(", ");
        first = false;
        try out.writer.print("\"{s}\"", .{kv.key_ptr.*});
    }
    return out.written();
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

    // The model library (PLAN.md M28 RH-1) and the part's family.
    var library: ?modellib.Library = null;
    defer if (library) |*l| l.deinit();
    var family: ?[]const u8 = null;
    if (!o.no_library) {
        if (modellib.findDir(a, io, o.library)) |dir| {
            var why: []const u8 = "";
            library = modellib.load(gpa, io, dir, &why) catch |e| blk: {
                try plan.note("no model library: {s} ({t}); every device gets a stub", .{ why, e });
                break :blk null;
            };
        } else try plan.note("no model library found (plugins/lib); every device gets a stub", .{});
    }
    if (library) |*lib| {
        if (o.family.len > 0) {
            if (lib.family(o.family) == null) {
                try err.print("ladybug scaffold: --family {s}: the library has no such family\n", .{o.family});
                return 2;
            }
            family = o.family;
            try plan.note("family {s}: --family", .{o.family});
        } else if (device) |*dv| if (lib.familyOfDevice(dv.name)) |f| {
            family = f;
            try plan.note("family {s}: the SVD's device {s}", .{ f, dv.name });
        };
        if (family == null) if (lib.familyOfImage(bytes)) |f| {
            family = f.id;
            try plan.note("family {s}: the image names it {d} times ('{s}'); give --family if that is wrong", .{ f.id, f.count, f.string });
        };
        if (family == null) try plan.note("family unknown: library models are matched by address only where one family claims it; give --family", .{});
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
    // A core named another way (`cortex-m4f`, `STM32F407`): the core
    // (PLAN.md M32 RE-4), so the arch follows from it.
    if (machine_file.cpuAlias(plan.cpu)) |al| {
        try plan.note("cpu {s}: what '{s}' names", .{ al.core, plan.cpu });
        plan.cpu = al.core;
        plan.fpu_none = al.fpu_none;
    }
    if (plan.cpu.len == 0) if (device) |*dv| if (dv.ladybugCpu()) |c| {
        plan.cpu = c;
        try plan.note("cpu {s}: the SVD's <cpu> ({s})", .{ c, dv.cpu.?.name });
    };
    // An SVD with no <cpu> (cmsis-svd-data's STM32F0 ones): the part its
    // device names, as a machine file's `cpu` would (PLAN.md M33 FT-7).
    if (plan.cpu.len == 0) if (device) |*dv| if (machine_file.cpuAlias(dv.name)) |al| {
        plan.cpu = al.core;
        plan.fpu_none = al.fpu_none;
        try plan.note("cpu {s}: the SVD's device {s} (it has no <cpu>)", .{ al.core, dv.name });
    };
    // Neither --cpu nor an SVD, but a family (--family, or the image names
    // it): the family's core, when cpuAlias knows the name. The default
    // (a Cortex-M4 for any M-profile image) is not a superset of every
    // part: an STM32U5's GPIO at 0x42020000 is inside the M4's bit-band
    // alias, so that machine does not even load (PLAN.md M33 FT-7). Only
    // for an image that is an M-profile one by the test below.
    if (plan.cpu.len == 0 and plan.arch.len == 0 and o.arch.len == 0) if (family) |f| if (machine_file.cpuAlias(f)) |al| {
        const m_image = if (elf_arch) |ea| blk: {
            if (ea != .arm) break :blk false;
            const im = image.?;
            const first = if (im.segments.len > 0) im.segments[0].data else &.{};
            break :blk im.entry & 1 != 0 and vectorTable(first) != null;
        } else vectorTable(bytes) != null;
        if (m_image and mArchOf(al.core) != null) {
            plan.cpu = al.core;
            plan.fpu_none = al.fpu_none;
            try plan.note("cpu {s}: the {s} family's core; give --cpu or --svd if the part's differs", .{ al.core, f });
        }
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
                if (plan.vector_table == null) if (im.segments.len > 0) if (vectorTableWithin(im.segments[0].addr, im.segments[0].data)) |vt| {
                    sp = vt.sp;
                    plan.vector_table = vt.at;
                    try plan.note("vector_table 0x{x:0>8}: the first vector table in the image, 0x{x} bytes into it (a second-stage boot loader before it, as an RP2040's boot2?): the core starts there, as the boot ROM would leave it", .{ vt.at, vt.at - im.segments[0].addr });
                };
                const mm = cortexMMap(im.segments, sp);
                plan.flash = mm.flash;
                plan.ram = mm.ram;
                plan.extra = mm.extra;
                // A family's own map (the RP2040's boot ROM, flash and
                // SRAM) over what the segments say.
                if (family) |f| if (library) |*lib| if (lib.family(f)) |fam| if (fam.memory) |mem| {
                    plan.family_memory = mem;
                    plan.family_machine = fam.machine;
                    try plan.note("memory: the {s} family's map from the model library ({s})", .{ f, fam.description });
                    if (fam.note) |n| try plan.note("{s}: {s}", .{ f, n });
                };
                if (plan.family_memory == null)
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
            plan.entry = im.entry;
            if (family) |f| if (library.?.family(f)) |fam| if (fam.memory) |mem| {
                plan.family_memory = mem;
                try plan.note("memory: the {s} family's map from the model library ({s})", .{ f, fam.description });
            };
            if (plan.family_memory == null) {
                const mips = std.mem.startsWith(u8, plan.arch, "mips");
                var rt: [2]Region = undefined;
                const nrt = if (mips) 0 else runtimeRam(bytes, &rt);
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
        if (plan.fpu_none) try machine_obj.put(a, "fpu", .{ .string = "none" });
        var mem: std.json.Array = .init(a);
        if (plan.flash) |f| {
            var r: std.json.ObjectMap = .empty;
            try r.put(a, "name", .{ .string = "flash" });
            try r.put(a, "kind", .{ .string = "rom" });
            try r.put(a, "base", try hexStr(a, f.base));
            try r.put(a, "size", try hexStr(a, f.size));
            try mem.append(.{ .object = r });
            if (f.base == 0x0800_0000 and plan.family_memory == null) {
                // STM32: the boot alias of flash at 0 (a family's own
                // map says what is at 0 instead: the H7's ITCM).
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
        if (plan.family_memory) |fm| {
            try machine_obj.put(a, "memory", fm);
            // The image goes into the first ROM.
            var first_rom: []const u8 = "ram";
            if (fm == .array) for (fm.array.items) |r| if (r == .object) if (str(r.object.get("kind"))) |k| if (std.mem.eql(u8, k, "rom")) {
                first_rom = str(r.object.get("name")) orelse "flash";
                break;
            };
            try machine_obj.put(a, "flash", .{ .string = first_rom });
        } else {
            try machine_obj.put(a, "memory", .{ .array = mem });
            try machine_obj.put(a, "flash", .{ .string = if (plan.flash != null) "flash" else "ram" });
        }
        if (plan.vector_table) |vt| try machine_obj.put(a, "vector_table", try hexStr(a, vt));
        if (plan.family_machine) |fm| if (fm == .object) {
            var it = fm.object.iterator();
            while (it.next()) |kv| {
                try machine_obj.put(a, kv.key_ptr.*, kv.value_ptr.*);
                try plan.note("\"{s}\": the family's (the model library's \"machine\"), over the image's", .{kv.key_ptr.*});
            }
        };
        if (isMArch(plan.arch)) if (device) |*dv| if (dv.cpu) |c| if (c.nvic_prio_bits) |n| try machine_obj.put(a, "nvic_prio_bits", .{ .integer = n });
        try machine_obj.put(a, "peripherals", .{ .array = .init(a) });
        try machine_obj.put(a, "unmapped", .{ .string = "log" });
        try plan.note("\"unmapped\": \"log\": an access to nothing reads 0 and is logged; run `ladybug emu -M machine.json --mmio-report r.json IMAGE` to see them", .{});
    }

    // The devices from the report: a library model where one matches
    // (PLAN.md M28 RH-1), a stub with the report's guesses for the rest.
    var plugins: std.ArrayList(PluginOut) = .empty;
    var gen = Gen{ .a = a, .machine = &machine_obj, .plugins = &plugins, .plan = &plan, .report = o.report, .patterns = &.{} };
    if (report_parsed) |rp| {
        const root = rp.value.object;
        const windows = if (root.get("windows")) |w| (if (w == .array) w.array.items else &.{}) else &.{};
        const patterns = if (root.get("patterns")) |p| (if (p == .array) p.array.items else &.{}) else &.{};
        gen.patterns = patterns;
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

            var regs: std.ArrayList(RegPlan) = .empty;
            var addrs: std.ArrayList(u64) = .empty;
            for (regs_v) |rv| {
                if (rv != .object) continue;
                const r = rv.object;
                const addr = parseHex(r.get("address")) orelse continue;
                const sg = if (r.get("suggest")) |sv| (if (sv == .object) sv.object else null) else null;
                const sites = if (r.get("sites")) |sv| (if (sv == .array) sv.array.items else &.{}) else &.{};
                const first_site = if (sites.len > 0 and sites[0] == .object) (str(sites[0].object.get("symbol")) orelse str(sites[0].object.get("pc"))) else null;
                try regs.append(a, .{
                    .offset = (addr - base) & ~@as(u64, 3),
                    .name = str(r.get("name")),
                    .rw = if (sg) |sv| std.mem.eql(u8, str(sv.get("model")) orelse "rw", "rw") else true,
                    .value = if (sg) |sv| parseHex(sv.get("value")) orelse 0 else 0,
                    .set_bits = if (sg) |sv| parseHex(sv.get("set_bits")) orelse 0 else 0,
                    .clear_bits = if (sg) |sv| parseHex(sv.get("clear_bits")) orelse 0 else 0,
                    .why = if (sg) |sv| str(sv.get("why")) orelse "" else "",
                    .reads = if (r.get("reads")) |x| (if (x == .integer) @intCast(x.integer) else 0) else 0,
                    .writes = if (r.get("writes")) |x| (if (x == .integer) @intCast(x.integer) else 0) else 0,
                    .site = first_site,
                });
                try addrs.append(a, addr);
            }

            // The library's models for the window, each at its own base.
            var placed: std.ArrayList(Region) = .empty;
            if (library) |*lib| {
                var ambiguous = false;
                const matches = try lib.match(a, family, svd_name, base, size, &ambiguous);
                if (ambiguous) try plan.note("0x{x:0>8}: the library has models at this address for some family; give --family to use one (a stub for now)", .{base});
                for (matches) |mt| {
                    var clash = false;
                    for (existing.items) |e| clash = clash or (mt.base < e.base + e.size and e.base < mt.base + mt.size);
                    for (gen.placed.items) |e| clash = clash or (mt.base < e.base + e.size and e.base < mt.base + mt.size);
                    if (clash) continue;
                    if (try gen.library(mt, if (mt.irq == null and mt.irqs == null) irq else null, "reach")) try placed.append(a, .{ .base = mt.base, .size = mt.size });
                }
            }

            // A library model placed for an earlier window may span this one
            // too: the RP2040's SET/CLR/XOR aliases of a block, 0x1000 apart,
            // are one model 0x4000 long.
            for (gen.placed.items) |p| if (p.base < base + size and base < p.base + p.size) try placed.append(a, p);

            // What no library model covers: a stub per run of 1 KiB blocks
            // (the whole window when nothing matched).
            if (placed.items.len == 0) {
                try gen.stub(svd_name, base, size, irq, regs.items);
                continue;
            }
            var left: std.ArrayList(RegPlan) = .empty;
            var blocks: std.ArrayList(u64) = .empty;
            for (regs.items, addrs.items) |r, addr| {
                var covered = false;
                for (placed.items) |p| covered = covered or (addr >= p.base and addr < p.base + p.size);
                if (covered) continue;
                try left.append(a, r);
                const blk = addr & ~@as(u64, 0x3ff);
                var seen = false;
                for (blocks.items) |b| seen = seen or b == blk;
                if (!seen) try blocks.append(a, blk);
            }
            std.mem.sort(u64, blocks.items, {}, std.sort.asc(u64));
            var i: usize = 0;
            while (i < blocks.items.len) {
                var j = i + 1;
                while (j < blocks.items.len and blocks.items[j] == blocks.items[j - 1] + 0x400) j += 1;
                const lo = blocks.items[i];
                const hi = blocks.items[j - 1] + 0x400;
                var in_run: std.ArrayList(RegPlan) = .empty;
                for (left.items) |r| {
                    const addr = base + r.offset;
                    if (addr >= lo and addr < hi) {
                        var rr = r;
                        rr.offset = addr - lo;
                        try in_run.append(a, rr);
                    }
                }
                try gen.stub(null, lo, hi - lo, null, in_run.items);
                i = j;
            }
        }
        if (plugins.items.len == 0) try plan.note("the report has no unmodelled device the machine does not map", .{});
    }

    // A new machine: the family's library models, all of them or (with
    // --triage) the ones the static device map names (PLAN.md M32 RE-4).
    var by_family: usize = 0;
    if (o.machine.len == 0 and !o.reached_only) if (library) |*lib| {
        if (family) |f| {
            var touched: ?[]const u64 = null;
            if (o.triage) {
                touched = try triageAddresses(a, gpa, io, o, &plan);
                if (touched == null) try plan.note("--triage: no static device map, so every library model of the family", .{});
            }
            var mem_regions: std.ArrayList(Region) = .empty;
            if (machine_obj.get("memory")) |ms| if (ms == .array) for (ms.array.items) |mr| {
                if (mr != .object) continue;
                const b = sizeOf(mr.object.get("base")) orelse continue;
                const sz = sizeOf(mr.object.get("size")) orelse continue;
                try mem_regions.append(a, .{ .base = b, .size = sz });
            };
            const w = try wireFamily(&gen, lib, f, touched, mem_regions.items, if (touched != null) "triage" else "family");
            by_family = w.wired;
            if (touched != null) {
                try plan.note("--triage: {d} library model(s) of the {s} family wired (\"wired\": \"triage\"), the ones the static device map says the code touches; {d} it does not touch left out", .{ w.wired, f, w.untouched });
            } else try plan.note("{d} library model(s) of the {s} family wired at their bases, reached or not (\"wired\": \"family\" in machine.json; a run's report says which the firmware touches, --triage the ones its code does): delete what you do not want, a model nothing touches costs nothing", .{ w.wired, f });
            if (w.clashes > 0) try plan.note("{d} library model instance(s) of the family left out: memory or an earlier model (the manifest's first for an address: an nRF52's TWIM before TWI) holds the address", .{w.clashes});
        }
    };
    if (report_parsed == null) {
        if (by_family > 0) {
            try plan.note("no --report: the family's models only; run emu --mmio-report with this machine, then scaffold --machine {s}/machine.json --report for what they leave", .{o.out});
        } else try plan.note("no --report: no device models; run emu --mmio-report with this machine, then scaffold --machine {s}/machine.json --report", .{o.out});
    }

    // An NVIC that has every interrupt a model was wired to (an F4's OTG_FS
    // is 67, past ARMv7-M's default of 64).
    if (isMArch(plan.arch) and !std.mem.eql(u8, plan.arch, "armv6m")) if (machine_obj.get("peripherals")) |pv| if (pv == .array) {
        var top: i64 = -1;
        for (pv.array.items) |pe| if (pe == .object) if (pe.object.get("irq")) |iv| if (iv == .integer) {
            top = @max(top, iv.integer);
        };
        const have: i64 = if (machine_obj.get("nvic_irqs")) |nv| (if (nv == .integer) nv.integer else 64) else 64;
        if (top >= have and top < 496) {
            try machine_obj.put(a, "nvic_irqs", .{ .integer = top + 1 });
            try plan.note("nvic_irqs {d}: a model is wired to interrupt {d}, past the NVIC's {d}", .{ top + 1, top, have });
        }
    };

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
    for (plugins.items) |p| if (p.text) |text| {
        const path = try std.fs.path.join(a, &.{ o.out, p.file.? });
        if (!try writeNew(io, path, text, o.force, err)) return 3;
    };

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
        try jw.objectField("family");
        try jw.write(family);
        try jw.objectField("plugins");
        try jw.beginArray();
        for (plugins.items) |p| {
            try jw.beginObject();
            try jw.objectField("file");
            if (p.file) |f| {
                try jw.write(if (p.text != null) try std.fs.path.join(a, &.{ o.out, f }) else f);
            } else try jw.write(null);
            try jw.objectField("peripheral");
            try jw.write(p.svd_name);
            try jw.objectField("base");
            try agent_json.hex(&jw, p.base);
            try jw.objectField("size");
            try agent_json.hex(&jw, p.size);
            try jw.objectField("registers");
            try jw.write(p.regs);
            try jw.objectField("wired");
            try jw.write(p.wired);
            try jw.objectField("library");
            if (p.library) |m| {
                try jw.write(m.id);
                try jw.objectField("matched_by");
                try jw.write(p.by);
                try jw.objectField("model");
                try jw.write(m.model);
                try jw.objectField("covers");
                try jw.write(m.covers);
                try jw.objectField("leaves_out");
                try jw.write(m.leaves_out);
            } else try jw.write(null);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("notes");
        try jw.write(plan.notes.items);
        try jw.endObject();
        try out.writeByte('\n');
    } else {
        try out.print("scaffold: {s} ({s}, {s})\n", .{ machine_path, plan.arch, plan.cpu });
        for (plugins.items) |p| {
            if (p.library) |m| {
                try out.print("  library {s}: {s} at 0x{x:0>8} ({s}; {s})\n", .{ m.id, p.svd_name orelse p.name, p.base, p.file orelse "machine keys", if (std.mem.eql(u8, p.wired, "reach")) "reached" else if (std.mem.eql(u8, p.wired, "triage")) "by triage" else "by family" });
            } else try out.print("  {s}/{s}: {s} at 0x{x:0>8}, {d} register(s)\n", .{ o.out, p.file.?, p.svd_name orelse "a device", p.base, p.regs });
        }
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
    // High-level handlers (M28 RH-2): a library given as a path, the
    // symbols ELF.
    if (m.get("hle")) |hs| if (hs == .array) for (hs.array.items) |*h| {
        if (h.* != .object) continue;
        if (h.object.getPtr("library")) |lv| if (lv.* == .string) {
            const s = lv.string;
            if ((std.mem.indexOfScalar(u8, s, '/') != null or std.mem.endsWith(u8, s, ".lua")) and !std.fs.path.isAbsolute(s))
                lv.* = .{ .string = try std.fs.path.join(a, &.{ dir, s }) };
        };
        if (h.object.getPtr("symbols")) |sv| if (sv.* == .string and !std.fs.path.isAbsolute(sv.string)) {
            sv.* = .{ .string = try std.fs.path.join(a, &.{ dir, sv.string }) };
        };
    };
    if (m.get("peripherals")) |ps| if (ps == .array) for (ps.array.items) |*p| {
        if (p.* != .object) continue;
        const pl = p.object.getPtr("plugin") orelse continue;
        if (pl.* != .string) continue;
        const s = pl.string;
        // A bare "uart.lua" is searched for (beside the binary, then the
        // machine file's directory): made absolute only when it is the
        // machine file's (M28 RH-2 found a copy losing the search).
        const bare_file = std.mem.indexOfScalar(u8, s, '/') == null and (std.mem.endsWith(u8, s, ".lua") or std.mem.endsWith(u8, s, ".so"));
        const is_path = std.mem.indexOfScalar(u8, s, '/') != null or bare_file;
        if (is_path and !std.fs.path.isAbsolute(s)) {
            const full = try std.fs.path.join(a, &.{ dir, s });
            const there = if (Io.Dir.cwd().access(io, full, .{})) |_| true else |_| false;
            if (!bare_file or there) pl.* = .{ .string = full };
        }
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

test "SVD and report text cannot write Lua of its own into a stub (M32 BUG-5)" {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const regs = [_]RegPlan{
        .{ .offset = 0, .name = "CR\"}\nos.exit()--\\", .rw = true, .value = 0, .set_bits = 0, .clear_bits = 0, .why = "x\ny = 1", .reads = 1, .writes = 1, .site = "f\r\n" },
    };
    try writeLua(&out.writer, "periph_x", "EVIL\nerror('pwned')", 0x4000_0000, "r\n.json", &regs, &.{"line\nbreak"});
    const t = out.written();
    try testing.expect(std.mem.indexOf(u8, t, "name = \"CR\\\"}\\nos.exit()--\\\\\", reset") != null);
    try testing.expect(std.mem.indexOf(u8, t, "\nerror(") == null);
    try testing.expect(std.mem.indexOf(u8, t, "\ny = 1") == null);
    try testing.expect(std.mem.indexOf(u8, t, "\nbreak") == null);
    try testing.expect(std.mem.indexOf(u8, t, "\n.json") == null);
    try testing.expect(std.mem.indexOf(u8, t, "for EVIL error('pwned') at") != null);
}

test "two stubs whose SVD names make one identifier get two machine names (M32 BUG-5)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var machine: std.json.ObjectMap = .empty;
    var plugins: std.ArrayList(PluginOut) = .empty;
    var plan = Plan{ .arena = a };
    var gen = Gen{ .a = a, .machine = &machine, .plugins = &plugins, .plan = &plan, .report = "r.json", .patterns = &.{} };
    const regs = [_]RegPlan{.{ .offset = 0, .name = "CR", .rw = true, .value = 0, .set_bits = 0, .clear_bits = 0, .why = "storage", .reads = 1, .writes = 1, .site = null }};
    try gen.stub("UART-1", 0x4000_0000, 0x400, null, &regs);
    try gen.stub("UART_1", 0x4000_1000, 0x400, null, &regs);
    const ps = machine.get("peripherals").?.array.items;
    try testing.expectEqual(2, ps.len);
    try testing.expectEqualStrings("uart_1", ps[0].object.get("name").?.string);
    try testing.expect(!std.mem.eql(u8, ps[0].object.get("name").?.string, ps[1].object.get("name").?.string));
}

test "library models for a report's windows, a stub for what they leave (M28 RH-1)" {
    const build_options = @import("build_options");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const a = testing.allocator;
    const base = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(base);
    // An F4's RCC/FLASH page, read at RCC.CR, FLASH.ACR and a CRC register
    // (0x40023000) no library model covers; and a page nothing is known at.
    const report =
        \\{ "schema": "ladybug.mmio-report/1", "patterns": [], "windows": [
        \\  { "name": null, "modelled": false, "base": "0x40023000", "size": "0x00001000", "svd_peripheral": null,
        \\    "registers": [ { "address": "0x40023800", "reads": 3, "writes": 1 },
        \\                   { "address": "0x40023c00", "reads": 1, "writes": 1 },
        \\                   { "address": "0x40023000", "reads": 1, "writes": 0 } ] },
        \\  { "name": null, "modelled": false, "base": "0x50060000", "size": "0x00001000", "svd_peripheral": null,
        \\    "registers": [ { "address": "0x50060004", "reads": 1, "writes": 0 } ] } ] }
    ;
    const rep_path = try std.fs.path.join(a, &.{ base, "r.json" });
    defer a.free(rep_path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = rep_path, .data = report });
    const out_dir = try std.fs.path.join(a, &.{ base, "out" });
    defer a.free(out_dir);
    const lib_dir = try std.fs.path.join(a, &.{ build_options.src_root, "plugins", "lib" });
    defer a.free(lib_dir);
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var err: Io.Writer.Allocating = .init(a);
    defer err.deinit();
    const rc = try run(a, io, &.{ build_options.hello_elf, "--out", out_dir, "--report", rep_path, "--family", "stm32f4", "--library", lib_dir, "--reached-only", "--json" }, &out.writer, &err.writer);
    try testing.expectEqual(0, rc);
    var parsed = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer parsed.deinit();
    const ps = parsed.value.object.get("plugins").?.array.items;
    try testing.expectEqualStrings("stm32f4", parsed.value.object.get("family").?.string);
    // RCC and FLASH from the library at their own bases, CRC's 1 KiB block
    // and the unknown page as stubs.
    try testing.expectEqual(4, ps.len);
    try testing.expectEqualStrings("stm32f4.rcc", ps[0].object.get("library").?.string);
    try testing.expectEqualStrings("0x40023800", ps[0].object.get("base").?.string);
    try testing.expectEqualStrings("address", ps[0].object.get("matched_by").?.string);
    try testing.expectEqualStrings("stm32f4.flash", ps[1].object.get("library").?.string);
    try testing.expect(ps[2].object.get("library").? == .null);
    try testing.expectEqualStrings("0x40023000", ps[2].object.get("base").?.string);
    try testing.expectEqualStrings("0x00000400", ps[2].object.get("size").?.string);
    try testing.expectEqualStrings("0x50060000", ps[3].object.get("base").?.string);
    // The machine names the library's plugin, with the model's args.
    const mpath = try std.fs.path.join(a, &.{ out_dir, "machine.json" });
    defer a.free(mpath);
    const mtext = try Io.Dir.cwd().readFileAlloc(io, mpath, a, .limited(1 << 20));
    defer a.free(mtext);
    try testing.expect(std.mem.indexOf(u8, mtext, "plugins/lib/stm32.lua") != null);
    try testing.expect(std.mem.indexOf(u8, mtext, "\"family\": \"f4\"") != null);
    // --no-library: the page is one stub, as before.
    const out2 = try std.fs.path.join(a, &.{ base, "out2" });
    defer a.free(out2);
    out.clearRetainingCapacity();
    _ = try run(a, io, &.{ build_options.hello_elf, "--out", out2, "--report", rep_path, "--no-library", "--json" }, &out.writer, &err.writer);
    var p2 = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer p2.deinit();
    try testing.expectEqual(2, p2.value.object.get("plugins").?.array.items.len);
}

test "a new machine gets every library model of its family, or with --triage the ones its code touches (M32 RE-4)" {
    const build_options = @import("build_options");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const a = testing.allocator;
    const base = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(base);
    const lib_dir = try std.fs.path.join(a, &.{ build_options.src_root, "plugins", "lib" });
    defer a.free(lib_dir);
    var diag: []const u8 = "";
    var lib = try modellib.load(a, io, lib_dir, &diag);
    defer lib.deinit();
    // What the family has: an instance per address, the manifest's first.
    var want: usize = 0;
    var seen: std.ArrayList(u64) = .empty;
    defer seen.deinit(a);
    for (lib.models) |m| if (m.forFamily("nrf52") and m.idle_cost == null) for (m.instances) |in| if (modellib.instanceFor(in, "nrf52")) {
        if (std.mem.indexOfScalar(u64, seen.items, in.base) != null) continue;
        try seen.append(a, in.base);
        want += 1;
    };

    // The hello firmware (a PL011 at 0x4000c000) as if it were an nRF52's.
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var err: Io.Writer.Allocating = .init(a);
    defer err.deinit();
    const d1 = try std.fs.path.join(a, &.{ base, "fam" });
    defer a.free(d1);
    try testing.expectEqual(0, try run(a, io, &.{ build_options.hello_elf, "--out", d1, "--family", "nrf52", "--library", lib_dir, "--json" }, &out.writer, &err.writer));
    var p1 = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer p1.deinit();
    const ps = p1.value.object.get("plugins").?.array.items;
    try testing.expectEqual(want, ps.len);
    for (ps) |p| try testing.expectEqualStrings("family", p.object.get("wired").?.string);
    // The machine says so per device, and loads as it is.
    const mpath = try std.fs.path.join(a, &.{ d1, "machine.json" });
    defer a.free(mpath);
    const mtext = try Io.Dir.cwd().readFileAlloc(io, mpath, a, .limited(1 << 20));
    defer a.free(mtext);
    var mdiag = machine_file.Diagnostic{};
    var m = try machine_file.parse(a, mtext, &mdiag);
    defer m.deinit();
    try testing.expectEqual(want, m.peripherals.len);
    try testing.expectEqual(want, std.mem.count(u8, mtext, "\"wired\": \"family\""));
    // What a Bluetooth image needs, with no hand edit (PLAN.md M33 FT-12
    // proofreading 8): the RADIO with its packet port, the timers and
    // RTCs that keep event time, the ECB that encrypts, the RNG at its
    // rate.
    var mv = try std.json.parseFromSlice(Value, a, mtext, .{});
    defer mv.deinit();
    var found: usize = 0;
    for (mv.value.object.get("peripherals").?.array.items) |pv| {
        const name = pv.object.get("name").?.string;
        const model = pv.object.get("model").?.string;
        const wants: ?[]const u8 = if (std.mem.eql(u8, name, "radio")) "radio" else if (std.mem.startsWith(u8, name, "timer")) "timer_exact" else if (std.mem.startsWith(u8, name, "rtc")) "rtc_exact" else if (std.mem.eql(u8, name, "ecb")) "ecb" else if (std.mem.eql(u8, name, "rng")) "rng" else null;
        const w = wants orelse continue;
        try testing.expectEqualStrings(w, model);
        found += 1;
        try testing.expectEqual(std.mem.eql(u8, name, "radio"), pv.object.get("net") != null);
        if (std.mem.eql(u8, name, "rng")) try testing.expectEqual(1920, pv.object.get("args").?.object.get("period").?.integer);
    }
    try testing.expectEqual(9, found); // RADIO, TIMER0-2, RTC0-2, ECB, RNG

    // --triage: the static device map sees the PL011's DR and FR, in the
    // window of the nRF52's TEMP: that one model, and none of the rest.
    out.clearRetainingCapacity();
    const d2 = try std.fs.path.join(a, &.{ base, "tri" });
    defer a.free(d2);
    try testing.expectEqual(0, try run(a, io, &.{ build_options.hello_elf, "--out", d2, "--family", "nrf52", "--library", lib_dir, "--triage", "--json" }, &out.writer, &err.writer));
    var p2 = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer p2.deinit();
    const ts = p2.value.object.get("plugins").?.array.items;
    try testing.expectEqual(1, ts.len);
    try testing.expectEqualStrings("0x4000c000", ts[0].object.get("base").?.string);
    try testing.expectEqualStrings("triage", ts[0].object.get("wired").?.string);

    // --reached-only, or extending a machine: no family models.
    out.clearRetainingCapacity();
    const d3 = try std.fs.path.join(a, &.{ base, "reach" });
    defer a.free(d3);
    try testing.expectEqual(0, try run(a, io, &.{ build_options.hello_elf, "--out", d3, "--family", "nrf52", "--library", lib_dir, "--reached-only", "--json" }, &out.writer, &err.writer));
    var p3 = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer p3.deinit();
    try testing.expectEqual(0, p3.value.object.get("plugins").?.array.items.len);
    out.clearRetainingCapacity();
    const d4 = try std.fs.path.join(a, &.{ base, "ext" });
    defer a.free(d4);
    try testing.expectEqual(0, try run(a, io, &.{ build_options.hello_elf, "--out", d4, "--machine", mpath, "--family", "nrf52", "--library", lib_dir, "--json" }, &out.writer, &err.writer));
    var p4 = try std.json.parseFromSlice(Value, a, out.written(), .{});
    defer p4.deinit();
    try testing.expectEqual(0, p4.value.object.get("plugins").?.array.items.len);
}

test "an SVD with no <cpu> names the core by its device (cmsis-svd-data's STM32F072x: the M0; M33 FT-7)" {
    const build_options = @import("build_options");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const a = testing.allocator;
    const base = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(base);
    const svd_path = try std.fs.path.join(a, &.{ base, "f072.svd" });
    defer a.free(svd_path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = svd_path, .data =
        \\<?xml version="1.0" encoding="utf-8"?>
        \\<device schemaVersion="1.1"><name>STM32F072x</name><addressUnitBits>8</addressUnitBits><width>32</width>
        \\<peripherals><peripheral><name>RCC</name><baseAddress>0x40021000</baseAddress>
        \\<registers><register><name>CR</name><addressOffset>0x0</addressOffset></register></registers></peripheral></peripherals></device>
    });
    const lib_dir = try std.fs.path.join(a, &.{ build_options.src_root, "plugins", "lib" });
    defer a.free(lib_dir);
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var err: Io.Writer.Allocating = .init(a);
    defer err.deinit();
    const d = try std.fs.path.join(a, &.{ base, "m" });
    defer a.free(d);
    try testing.expectEqual(0, try run(a, io, &.{ build_options.hello_elf, "--out", d, "--svd", svd_path, "--library", lib_dir, "--reached-only", "--json" }, &out.writer, &err.writer));
    const mpath = try std.fs.path.join(a, &.{ d, "machine.json" });
    defer a.free(mpath);
    const mtext = try Io.Dir.cwd().readFileAlloc(io, mpath, a, .limited(1 << 20));
    defer a.free(mtext);
    var p = try std.json.parseFromSlice(Value, a, mtext, .{});
    defer p.deinit();
    try testing.expectEqualStrings("cortex-m0", p.value.object.get("cpu").?.string);
    try testing.expectEqualStrings("armv6m", p.value.object.get("arch").?.string);
}

test "with no SVD and no --cpu the family names the core (an STM32U5 is a Cortex-M33, not the default M4; M33 FT-7)" {
    const build_options = @import("build_options");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const a = testing.allocator;
    const base = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer a.free(base);
    const lib_dir = try std.fs.path.join(a, &.{ build_options.src_root, "plugins", "lib" });
    defer a.free(lib_dir);
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var err: Io.Writer.Allocating = .init(a);
    defer err.deinit();
    const Case = struct { args: []const []const u8, cpu: []const u8, arch: []const u8 };
    const cases = [_]Case{
        // The family alone: its core, and the arch that follows.
        .{ .args = &.{ "--family", "stm32u5" }, .cpu = "cortex-m33", .arch = "armv8m.main" },
        .{ .args = &.{ "--family", "stm32l0" }, .cpu = "cortex-m0+", .arch = "armv6m" },
        // --cpu and --arch are still the user's.
        .{ .args = &.{ "--family", "stm32u5", "--cpu", "cortex-m4" }, .cpu = "cortex-m4", .arch = "armv7m" },
        .{ .args = &.{ "--family", "stm32l0", "--arch", "armv7m" }, .cpu = "cortex-m4", .arch = "armv7m" },
        // A family cpuAlias has no core for: the default.
        // The non-ST families: the SAM3X is a Cortex-M3, the K64F an M4
        // by its own alias, not by the default.
        .{ .args = &.{ "--family", "sam3x" }, .cpu = "cortex-m3", .arch = "armv7m" },
        .{ .args = &.{ "--family", "k64f" }, .cpu = "cortex-m4", .arch = "armv7m" },
        .{ .args = &.{ "--family", "mps2" }, .cpu = "cortex-m4", .arch = "armv7m" },
    };
    for (cases, 0..) |c, i| {
        out.clearRetainingCapacity();
        const d = try std.fmt.allocPrint(a, "{s}/m{d}", .{ base, i });
        defer a.free(d);
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(a);
        try argv.appendSlice(a, &.{ build_options.hello_elf, "--out", d, "--library", lib_dir, "--reached-only", "--json" });
        try argv.appendSlice(a, c.args);
        try testing.expectEqual(0, try run(a, io, argv.items, &out.writer, &err.writer));
        const mpath = try std.fs.path.join(a, &.{ d, "machine.json" });
        defer a.free(mpath);
        const mtext = try Io.Dir.cwd().readFileAlloc(io, mpath, a, .limited(1 << 20));
        defer a.free(mtext);
        var p = try std.json.parseFromSlice(Value, a, mtext, .{});
        defer p.deinit();
        try testing.expectEqualStrings(c.cpu, p.value.object.get("cpu").?.string);
        try testing.expectEqualStrings(c.arch, p.value.object.get("arch").?.string);
    }
}
test "a vector table's stack pointer has its low bits cleared, as the core does" {
    // The P2IM CNC's: 0x2001ffff.
    const vt = vectorTable(&[_]u8{ 0xff, 0xff, 0x01, 0x20, 0x61, 0x92, 0x00, 0x08 }).?;
    try testing.expectEqual(0x2001_fffc, vt.sp);
}

test "a vector table past a boot2 is found at its VTOR-aligned offset (M31 RE-3)" {
    // An RP2040 image: 256 bytes of boot2 code, then the table at +0x100.
    var seg = [_]u8{0} ** 0x200;
    for (0..0x100) |i| seg[i] = @truncate(i *% 37 +% 1); // not a table at 0 or 0x80
    const words = [_]u32{ 0x2004_2000, 0x1000_01f7, 0x1000_01c3, 0x1000_01c5 };
    for (words, 0..) |w, i| std.mem.writeInt(u32, seg[0x100 + 4 * i ..][0..4], w, .little);
    const vt = vectorTableWithin(0x1000_0000, &seg).?;
    try testing.expectEqual(0x1000_0100, vt.at);
    try testing.expectEqual(0x1000_01f7, vt.reset);
    // A reset vector outside the segment is not one.
    std.mem.writeInt(u32, seg[0x104..][0..4], 0x0800_01f7, .little);
    try testing.expect(vectorTableWithin(0x1000_0000, &seg) == null);
}
