//! Where does a raw image go? (`--base auto`, `ladybug inspect`; PLAN.md
//! M17.) A dumped ROM carries no load address, but its contents point at
//! themselves: literal pools and tables hold the addresses of strings and
//! functions in the same image. Under the right base those pointers land
//! on string starts and function prologues; under a wrong one they land
//! on noise.
//!
//! In order:
//!
//!   1. A Linux kernel header that says where it goes: an arm64 or RISC-V
//!      `Image` (text_offset from the load region's base, as QEMU's
//!      `-kernel` places it) or an ARM zImage (position-independent: QEMU's
//!      RAM + 0x10000).
//!   2. For Cortex-M, the vector table: the initial SP lies in a RAM region
//!      and the handlers are odd addresses that must all land in the image,
//!      which leaves few bases (often one, which then wins outright); the
//!      pointer score below picks among several.
//!   3. Pointers: every aligned word, and every ARM `movw`+`movt`, MIPS
//!      `lui`+`addiu`/`ori` and RISC-V `lui`+`addi` pair, is taken as an
//!      address. Each one votes for every 4 KiB-aligned base that would put
//!      it on a target -- a string start (NUL before, four printable
//!      characters, NUL after), a prologue the frontend's instruction set
//!      uses (push with lr, stp x29/x30, `addiu sp, sp, -n`, `addi sp, sp,
//!      -n`, ...), or the instruction after a return and its padding (the
//!      next function, whatever it starts with). Since a
//!      base is a multiple of 4 KiB, a pointer only meets targets with its
//!      own low 12 bits, so the vote costs pointers x targets / 4096, not
//!      pointers x targets x bases. Bases outside the machine's ROM and RAM
//!      (and, on MIPS, their KSEG0/KSEG1 windows) get no votes.
//!
//! The highest score wins if it clearly beats the runner-up (`clear`);
//! otherwise the answer is "no clear base".

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The instruction set to look for prologues in, and the pointer width and
/// byte order.
pub const Arch = enum {
    /// Cortex-M: Thumb only, function pointers odd.
    thumb,
    /// 32-bit A profile: ARM and Thumb.
    arm,
    a64,
    mips_be,
    mips_le,
    riscv32,
    /// No machine given: strings only, little-endian 32-bit words.
    any,
};

pub const Region = struct {
    base: u64,
    size: u64,
    ram: bool,
    /// The machine's load region (its `"flash"`): where a Linux header's
    /// offset counts from.
    load: bool = false,
};

pub const Candidate = struct { base: u64, score: u32 };

pub const Method = enum {
    linux_header,
    /// An x86 ROM: its reset vector at the top of 4 GiB.
    reset_vector,
    vector_table,
    pointers,

    pub fn name(m: Method) []const u8 {
        return switch (m) {
            .linux_header => "Linux image header",
            .reset_vector => "x86 reset vector",
            .vector_table => "Cortex-M vector table + pointers",
            .pointers => "pointers to strings and prologues",
        };
    }
};

pub const Result = struct {
    /// The base, if one clearly won.
    base: ?u64 = null,
    method: Method = .pointers,
    /// Which header, for `linux_header`.
    note: []const u8 = "",
    top_buf: [8]Candidate = undefined,
    ntop: usize = 0,
    /// The targets (string starts, prologues) and distinct pointers found.
    targets: usize = 0,
    pointers: usize = 0,

    pub fn top(self: *const Result) []const Candidate {
        return self.top_buf[0..self.ntop];
    }

    /// Why the base won, or how close it came: "(score 21, runner-up 2;
    /// pointers to strings and prologues)".
    pub fn explain(self: *const Result, w: *std.Io.Writer) !void {
        const t = self.top();
        if (self.method == .linux_header or self.method == .reset_vector) return w.print("({s})", .{self.note});
        if (t.len == 0) return w.writeAll("(no pointer lands on a string or a function)");
        const second: u32 = if (t.len > 1) t[1].score else 0;
        if (self.method == .vector_table and t.len == 1)
            return w.print("(score {d}; the only base the vector table allows)", .{t[0].score});
        try w.print("(score {d}, runner-up {d}; {s})", .{ t[0].score, second, self.method.name() });
    }
};

/// The best score must be at least this, at least twice the runner-up's,
/// and ahead of it by `MIN_LEAD`: random data's best and runner-up are a
/// vote or two apart, however many votes it casts.
pub const MIN_SCORE = 3;
pub const MIN_LEAD = 3;

pub fn clear(best: u32, second: u32) bool {
    return best >= MIN_SCORE and best >= 2 * second and best >= second + MIN_LEAD;
}

const PAGE: u64 = 0x1000;

const STR: u8 = 1;
/// Code at an even address reached by an even pointer (ARM, A64, MIPS,
/// RISC-V).
const CODE: u8 = 2;
/// Thumb code, reached by an odd pointer.
const THUMB: u8 = 4;

pub fn find(gpa: Allocator, bytes: []const u8, arch: Arch, machine_regions: []const Region) !Result {
    var res = Result{};
    // MIPS code runs at KSEG0/KSEG1 addresses: the low 512 MiB of physical
    // memory seen at 0x80000000 and 0xa0000000.
    var rbuf: [64]Region = undefined;
    var nr: usize = 0;
    for (machine_regions) |r| {
        if (nr == rbuf.len) break;
        rbuf[nr] = r;
        nr += 1;
        if ((arch == .mips_be or arch == .mips_le) and r.base < 0x2000_0000) {
            for ([_]u64{ 0x8000_0000, 0xa000_0000 }) |seg| {
                if (nr == rbuf.len) break;
                rbuf[nr] = r;
                rbuf[nr].base = seg | r.base;
                rbuf[nr].size = @min(r.size, 0x2000_0000 - r.base);
                nr += 1;
            }
        }
    }
    // Without a machine: anywhere in 4 GiB.
    if (nr == 0) {
        rbuf[0] = .{ .base = 0, .size = 1 << 32, .ram = true };
        nr = 1;
    }
    const regions = rbuf[0..nr];

    if (linuxHeader(bytes, arch, regions)) |h| {
        res.method = .linux_header;
        res.note = h.note;
        res.base = h.base;
        res.top_buf[0] = .{ .base = h.base, .score = 0 };
        res.ntop = 1;
        return res;
    }

    if (arch == .any) if (resetVector(bytes, regions)) |b| {
        res.method = .reset_vector;
        res.note = "x86 reset vector: the image ends at 4 GiB";
        res.base = b;
        res.top_buf[0] = .{ .base = b, .score = 0 };
        res.ntop = 1;
        return res;
    };

    var votes = try pointerVotes(gpa, bytes, arch, regions, &res);
    defer votes.deinit();

    var cands: std.ArrayList(Candidate) = .empty;
    defer cands.deinit(gpa);
    if (arch == .thumb) if (vectorTable(bytes, regions)) |vt| {
        // Only bases under which every handler lands in the image.
        res.method = .vector_table;
        for (regions) |r| {
            const lo_raw = if (vt.hi + 1 > bytes.len) vt.hi + 1 - bytes.len else 0;
            var b = std.mem.alignForward(u64, @max(lo_raw, r.base), PAGE);
            const stop = @min(vt.lo, r.base +| r.size -| 1);
            var n: usize = 0;
            while (b <= stop and n < 1 << 16) : ({
                b += PAGE;
                n += 1;
            }) try cands.append(gpa, .{ .base = b, .score = votes.get(b) orelse 0 });
        }
        // No base fits it: a table-like start that is not one.
        if (cands.items.len == 0) res.method = .pointers;
    };
    if (res.method == .pointers) {
        var it = votes.iterator();
        while (it.next()) |e| try cands.append(gpa, .{ .base = e.key_ptr.*, .score = e.value_ptr.* });
    }
    std.mem.sort(Candidate, cands.items, {}, struct {
        fn lt(_: void, a: Candidate, b: Candidate) bool {
            return if (a.score != b.score) a.score > b.score else a.base < b.base;
        }
    }.lt);
    res.ntop = @min(cands.items.len, res.top_buf.len);
    @memcpy(res.top_buf[0..res.ntop], cands.items[0..res.ntop]);
    if (res.ntop > 0) {
        const second: u32 = if (res.ntop > 1) res.top_buf[1].score else 0;
        // The vector table allowing one base is enough on its own.
        if (clear(res.top_buf[0].score, second) or (res.method == .vector_table and cands.items.len == 1)) res.base = res.top_buf[0].base;
    }
    return res;
}

/// An x86 BIOS-style ROM: a multiple of 64 KiB whose last 16 bytes, the
/// reset vector, start with a jump, and a region that reaches 4 GiB to
/// hold it. Its base is 4 GiB less its size.
fn resetVector(b: []const u8, regions: []const Region) ?u64 {
    if (b.len == 0 or b.len % 0x10000 != 0 or b.len > 16 << 20) return null;
    switch (b[b.len - 16]) {
        0xe9, 0xeb, 0xea => {},
        else => return null,
    }
    const base = (1 << 32) - @as(u64, b.len);
    for (regions) |r| if (r.base <= base and r.base +| r.size >= 1 << 32) return base;
    return null;
}

/// A Linux kernel image that says where it loads.
fn linuxHeader(b: []const u8, arch: Arch, regions: []const Region) ?struct { base: u64, note: []const u8 } {
    if (b.len < 0x40) return null;
    var load: ?Region = null;
    for (regions) |r| if (r.load) {
        load = r;
        break;
    };
    if (load == null) for (regions) |r| if (r.ram) {
        load = r;
        break;
    };
    const ram = load orelse return null;
    const magic = b[0x38..0x3c];
    const text_offset = std.mem.readInt(u64, b[8..16], .little);
    if ((arch == .a64 or arch == .any) and std.mem.eql(u8, magic, "ARM\x64")) {
        // QEMU puts the Image at RAM + text_offset, moved past its 2 MiB
        // boot stub when that is less.
        const off = if (text_offset < 2 << 20) text_offset + (2 << 20) else text_offset;
        return .{ .base = ram.base + off, .note = "arm64 Image header (text_offset, past QEMU's 2 MiB stub)" };
    }
    if ((arch == .riscv32 or arch == .any) and std.mem.eql(u8, magic, "RSC\x05")) {
        return .{ .base = ram.base + text_offset, .note = "RISC-V Image header (text_offset)" };
    }
    if ((arch == .arm or arch == .any) and std.mem.readInt(u32, b[0x24..0x28], .little) == 0x016f_2818) {
        const start = std.mem.readInt(u32, b[0x28..0x2c], .little);
        if (start != 0) return .{ .base = start, .note = "ARM zImage header (its start address)" };
        return .{ .base = ram.base + 0x10000, .note = "ARM zImage header (position-independent: QEMU's RAM + 0x10000)" };
    }
    return null;
}

/// A Cortex-M vector table at the image's start: the lowest and highest
/// handler, and how many there are.
fn vectorTable(b: []const u8, regions: []const Region) ?struct { lo: u64, hi: u64, n: u32 } {
    if (b.len < 64) return null;
    const sp = std.mem.readInt(u32, b[0..4], .little);
    if (sp % 4 != 0) return null;
    var in_ram = false;
    for (regions) |r| {
        if (r.ram and sp > r.base and sp <= r.base + r.size) in_ram = true;
    }
    if (!in_ram) return null;
    if (std.mem.readInt(u32, b[4..8], .little) & 1 == 0) return null;
    var lo: u64 = std.math.maxInt(u64);
    var hi: u64 = 0;
    var n: u32 = 0;
    for (1..16) |i| {
        // 7-10 and 13 are reserved.
        if ((i >= 7 and i <= 10) or i == 13) continue;
        const v = std.mem.readInt(u32, b[4 * i ..][0..4], .little);
        if (v == 0) continue;
        if (v & 1 == 0) return null;
        lo = @min(lo, v - 1);
        hi = @max(hi, v - 1);
        n += 1;
    }
    return .{ .lo = lo, .hi = hi, .n = n };
}

fn printable(c: u8) bool {
    return (c >= 0x20 and c < 0x7f) or c == '\n' or c == '\t' or c == '\r';
}

/// The targets: string starts and prologues, by offset, with their kinds.
fn findTargets(gpa: Allocator, b: []const u8, arch: Arch, offs: *std.ArrayList(u32), kinds: *std.ArrayList(u8)) !void {
    if (b.len > std.math.maxInt(u32)) return;
    // String starts.
    var i: usize = 0;
    while (i < b.len) {
        if (!printable(b[i]) or (i > 0 and b[i - 1] != 0)) {
            i += 1;
            continue;
        }
        var j = i;
        while (j < b.len and printable(b[j])) j += 1;
        if (j < b.len and b[j] == 0 and j - i >= 4) {
            try offs.append(gpa, @intCast(i));
            try kinds.append(gpa, STR);
        }
        i = j + 1;
    }
    // Prologues, and the code just past a return (and its padding): the
    // next function's first instruction, prologue or not.
    var off: usize = 0;
    var pending: ?Target = null;
    const step: usize = switch (arch) {
        .thumb, .riscv32 => 2,
        .arm => 2,
        .a64, .mips_be, .mips_le => 4,
        .any => return,
    };
    while (off + 4 <= b.len) : (off += step) {
        var kind = prologue(b[off..][0..4], off, arch);
        if (pending) |p| if (p.at == off) {
            kind |= p.kind;
            pending = null;
        };
        if (afterReturn(b, off, arch)) |t| pending = t;
        if (kind != 0) {
            try offs.append(gpa, @intCast(off));
            try kinds.append(gpa, kind);
        }
    }
}

const Target = struct { at: usize, kind: u8 };

/// Is there a return at `off`? Where the next function starts, past any
/// padding.
fn afterReturn(b: []const u8, off: usize, arch: Arch) ?Target {
    const w = b[off..][0..4];
    const h0 = std.mem.readInt(u16, w[0..2], .little);
    const h1 = std.mem.readInt(u16, w[2..4], .little);
    const le = std.mem.readInt(u32, w, .little);
    var t: Target = switch (arch) {
        .thumb, .arm => blk: {
            // ARM: bx lr; pop {..., pc}; pop {pc}.
            if (arch == .arm and off % 4 == 0 and (le == 0xe12f_ff1e or le & 0xffff_8000 == 0xe8bd_8000 or le == 0xe49d_f004))
                break :blk .{ .at = off + 4, .kind = CODE };
            // Thumb: bx lr; pop {..., pc}; pop.w {..., pc}.
            if (h0 == 0x4770 or h0 & 0xff00 == 0xbd00) break :blk .{ .at = off + 2, .kind = THUMB };
            if (h0 == 0xe8bd and h1 & 0x8000 != 0) break :blk .{ .at = off + 4, .kind = THUMB };
            return null;
        },
        .a64 => if (le == 0xd65f_03c0) .{ .at = off + 4, .kind = CODE } else return null,
        // jr ra, then its delay slot.
        .mips_be => if (std.mem.readInt(u32, w, .big) == 0x03e0_0008) .{ .at = off + 8, .kind = CODE } else return null,
        .mips_le => if (le == 0x03e0_0008) .{ .at = off + 8, .kind = CODE } else return null,
        // ret (c.jr ra, or jalr x0, 0(ra)).
        .riscv32 => if (h0 == 0x8082) .{ .at = off + 2, .kind = CODE } else if (le == 0x0000_8067) .{ .at = off + 4, .kind = CODE } else return null,
        .any => return null,
    };
    // Padding: zeros and the instruction sets' nops.
    var k: usize = 0;
    while (k < 4 and t.at + 4 <= b.len) : (k += 1) {
        const n = std.mem.readInt(u32, b[t.at..][0..4], if (arch == .mips_be) .big else .little);
        const nh: u16 = @truncate(n);
        if (t.kind == THUMB and (nh == 0 or nh == 0xbf00 or nh == 0x46c0)) {
            t.at += 2;
        } else if (arch == .riscv32 and (nh == 0 or nh == 0x0001)) {
            t.at += 2;
        } else if (t.kind == CODE and (n == 0 or n == 0xe1a0_0000 or n == 0xe320_f000 or n == 0xd503_201f or n == 0x0000_0013)) {
            t.at += 4;
        } else break;
    }
    return t;
}

/// Is there a function prologue at `off`? Which kind of target, or 0.
fn prologue(w4: *const [4]u8, off: usize, arch: Arch) u8 {
    const h0 = std.mem.readInt(u16, w4[0..2], .little);
    const h1 = std.mem.readInt(u16, w4[2..4], .little);
    const le = std.mem.readInt(u32, w4, .little);
    switch (arch) {
        .thumb, .arm => {
            // Thumb: push {..., lr}; push.w {..., lr} (stmdb sp!).
            var k: u8 = 0;
            // And b . (a default handler).
            if (h0 & 0xff00 == 0xb500 or (h0 == 0xe92d and h1 & 0x4000 != 0) or h0 == 0xe7fe) k |= THUMB;
            if (arch == .arm and off % 4 == 0) {
                // ARM: push {..., lr}; push {lr}; mov ip, sp; sub sp, sp, #n.
                if (le & 0xffff_4000 == 0xe92d_4000 or le == 0xe52d_e004 or le == 0xe1a0_c00d or le & 0xffff_f000 == 0xe24d_d000) k |= CODE;
            }
            return k;
        },
        .a64 => {
            // stp xA, xB, [sp, #-n]!; sub sp, sp, #n; paciasp; bti c.
            if (le & 0xffc0_03e0 == 0xa980_03e0 or le & 0xff00_03ff == 0xd100_03ff or le == 0xd503_233f or le == 0xd503_245f) return CODE;
            return 0;
        },
        .mips_be, .mips_le => {
            // addiu sp, sp, -n
            const w = std.mem.readInt(u32, w4, if (arch == .mips_be) .big else .little);
            return if (w & 0xffff_8000 == 0x27bd_8000) CODE else 0;
        },
        .riscv32 => {
            // addi sp, sp, -n; c.addi16sp -n; c.addi sp, -n
            if (h0 & 3 == 3) return if (le & 0x800f_ffff == 0x8001_0113) CODE else 0;
            if (h0 & 0xef83 == 0x6101 and h0 & 0x1000 != 0) return CODE;
            if (h0 & 0xef83 == 0x0101 and h0 & 0x1000 != 0) return CODE;
            return 0;
        },
        .any => return 0,
    }
}

fn inRegions(regions: []const Region, a: u64) bool {
    for (regions) |r| if (a >= r.base and a - r.base < r.size) return true;
    return false;
}

/// The pointers: aligned words, and the addresses MIPS, RISC-V and ARM
/// (movw/movt) build in two instructions. Only those that could land in a
/// region are kept.
fn findPointers(gpa: Allocator, b: []const u8, arch: Arch, regions: []const Region, out: *std.ArrayList(u64)) !void {
    var lo_addr: u64 = std.math.maxInt(u64);
    var hi_addr: u64 = 0;
    for (regions) |r| {
        lo_addr = @min(lo_addr, r.base);
        hi_addr = @max(hi_addr, r.base +| r.size +| b.len);
    }
    const keep = struct {
        fn f(l: u64, h: u64, p: u64) bool {
            return p >= l and p < h;
        }
    }.f;
    switch (arch) {
        .a64 => {
            var off: usize = 0;
            while (off + 8 <= b.len) : (off += 8) {
                const p = std.mem.readInt(u64, b[off..][0..8], .little);
                if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
            }
        },
        else => {
            const endian: std.builtin.Endian = if (arch == .mips_be) .big else .little;
            var off: usize = 0;
            while (off + 4 <= b.len) : (off += 4) {
                const p = std.mem.readInt(u32, b[off..][0..4], endian);
                if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
            }
        },
    }
    if (arch == .mips_be or arch == .mips_le) {
        const endian: std.builtin.Endian = if (arch == .mips_be) .big else .little;
        var off: usize = 0;
        while (off + 4 <= b.len) : (off += 4) {
            const w = std.mem.readInt(u32, b[off..][0..4], endian);
            if (w >> 26 != 0x0f) continue; // lui
            const rt = (w >> 16) & 31;
            const upper: u32 = (w & 0xffff) << 16;
            var k: usize = 1;
            while (k <= 8 and off + 4 * k + 4 <= b.len) : (k += 1) {
                const x = std.mem.readInt(u32, b[off + 4 * k ..][0..4], endian);
                if ((x >> 21) & 31 != rt) continue;
                const imm: u32 = x & 0xffff;
                const p: u32 = switch (x >> 26) {
                    0x09 => upper +% @as(u32, @bitCast(@as(i32, @as(i16, @bitCast(@as(u16, @truncate(imm))))))), // addiu
                    0x0d => upper | imm, // ori
                    else => continue,
                };
                if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
                break;
            }
        }
    }
    if (arch == .thumb or arch == .arm) {
        // Thumb-2 movw rd, #lo; movt rd, #hi, a few instructions apart.
        var off: usize = 0;
        while (off + 4 <= b.len) : (off += 2) {
            const lo = thumbMov(b[off..][0..4], 0xf240) orelse continue;
            var at = off + 4;
            while (at + 4 <= b.len and at <= off + 16) : (at += 2) {
                const hi = thumbMov(b[at..][0..4], 0xf2c0) orelse continue;
                if (hi.rd != lo.rd) continue;
                const p = @as(u32, hi.imm) << 16 | lo.imm;
                if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
                break;
            }
        }
    }
    if (arch == .arm) {
        // ARM movw rd, #lo; movt rd, #hi.
        var off: usize = 0;
        while (off + 4 <= b.len) : (off += 4) {
            const w = std.mem.readInt(u32, b[off..][0..4], .little);
            if (w & 0x0ff0_0000 != 0x0300_0000) continue;
            var k: usize = 1;
            while (k <= 4 and off + 4 * k + 4 <= b.len) : (k += 1) {
                const x = std.mem.readInt(u32, b[off + 4 * k ..][0..4], .little);
                if (x & 0x0ff0_0000 != 0x0340_0000 or (x >> 12) & 15 != (w >> 12) & 15) continue;
                const p = (((x >> 4) & 0xf000) | (x & 0xfff)) << 16 | ((w >> 4) & 0xf000) | (w & 0xfff);
                if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
                break;
            }
        }
    }
    if (arch == .riscv32) {
        var off: usize = 0;
        while (off + 4 <= b.len) : (off += 2) {
            const w = std.mem.readInt(u32, b[off..][0..4], .little);
            if (w & 0x7f != 0x37) continue; // lui
            const rd = (w >> 7) & 31;
            if (rd == 0) continue;
            const upper = w & 0xffff_f000;
            var at = off + 4;
            var k: usize = 0;
            while (k < 6 and at + 4 <= b.len) : (k += 1) {
                const x = std.mem.readInt(u32, b[at..][0..4], .little);
                if (x & 3 != 3) {
                    at += 2;
                    continue;
                }
                at += 4;
                const op = x & 0x7f;
                // addi (funct3 0) or a load, with rs1 = rd.
                if ((op == 0x13 and (x >> 12) & 7 == 0 or op == 0x03) and (x >> 15) & 31 == rd) {
                    const p = upper +% @as(u32, @bitCast(@as(i32, @bitCast(x)) >> 20));
                    if (keep(lo_addr, hi_addr, p)) try out.append(gpa, p);
                    break;
                }
            }
        }
    }
}

/// A Thumb-2 MOVW (`op` 0xf240) or MOVT (0xf2c0), encoding T3: its
/// register and 16-bit immediate.
fn thumbMov(w: *const [4]u8, op: u16) ?struct { rd: u4, imm: u16 } {
    const h0 = std.mem.readInt(u16, w[0..2], .little);
    const h1 = std.mem.readInt(u16, w[2..4], .little);
    if (h0 & 0xfbf0 != op or h1 & 0x8000 != 0) return null;
    const imm = ((h0 & 0xf) << 12) | (((h0 >> 10) & 1) << 11) | (((h1 >> 12) & 7) << 8) | (h1 & 0xff);
    return .{ .rd = @truncate(h1 >> 8), .imm = imm };
}

/// Each pointer's votes for the bases that put it on a target.
fn pointerVotes(gpa: Allocator, b: []const u8, arch: Arch, regions: []const Region, res: *Result) !std.AutoHashMap(u64, u32) {
    var votes = std.AutoHashMap(u64, u32).init(gpa);
    errdefer votes.deinit();

    var offs: std.ArrayList(u32) = .empty;
    defer offs.deinit(gpa);
    var kinds: std.ArrayList(u8) = .empty;
    defer kinds.deinit(gpa);
    try findTargets(gpa, b, arch, &offs, &kinds);
    res.targets = offs.items.len;

    var ptrs: std.ArrayList(u64) = .empty;
    defer ptrs.deinit(gpa);
    try findPointers(gpa, b, arch, regions, &ptrs);
    std.mem.sort(u64, ptrs.items, {}, std.sort.asc(u64));
    // Distinct values only: a table repeating one address is one vote.
    var n: usize = 0;
    for (ptrs.items) |p| {
        if (n > 0 and ptrs.items[n - 1] == p) continue;
        ptrs.items[n] = p;
        n += 1;
    }
    const uniq = ptrs.items[0..n];
    res.pointers = n;

    // Targets bucketed by their low 12 bits.
    const NB = PAGE;
    var start = try gpa.alloc(u32, NB + 1);
    defer gpa.free(start);
    @memset(start, 0);
    for (offs.items) |o| start[(o & (NB - 1)) + 1] += 1;
    for (1..NB + 1) |k| start[k] += start[k - 1];
    const slot = try gpa.alloc(u32, offs.items.len);
    defer gpa.free(slot);
    var fill = try gpa.dupe(u32, start[0..NB]);
    defer gpa.free(fill);
    for (offs.items, 0..) |o, k| {
        slot[fill[o & (NB - 1)]] = @intCast(k);
        fill[o & (NB - 1)] += 1;
    }

    for (uniq) |p| {
        // An even pointer reaches strings and even code; an odd one
        // reaches Thumb code (at p - 1) or a string at an odd address.
        const tries = [_]struct { q: u64, mask: u8 }{
            .{ .q = p, .mask = if (p & 1 == 0) STR | CODE else STR },
            .{ .q = p -% 1, .mask = if (p & 1 == 1) THUMB else 0 },
        };
        for (tries) |t| {
            if (t.mask == 0) continue;
            const bucket = t.q & (NB - 1);
            for (slot[start[bucket]..start[bucket + 1]]) |k| {
                if (kinds.items[k] & t.mask == 0) continue;
                const o = offs.items[k];
                if (t.q < o) continue;
                const base = t.q - o;
                if (!inRegions(regions, base)) continue;
                const gop = try votes.getOrPut(base);
                gop.value_ptr.* = if (gop.found_existing) gop.value_ptr.* + 1 else 1;
            }
        }
    }
    return votes;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A synthetic image linked at `base`: strings and prologues, and a table
/// of pointers to them.
fn synthetic(gpa: Allocator, base: u32) ![]u8 {
    const img = try gpa.alloc(u8, 0x4000);
    @memset(img, 0);
    var prng = std.Random.DefaultPrng.init(base);
    const rand = prng.random();
    // 64 strings from 0x2000, 16 functions (ARM push {r4, lr}) from 0x1000,
    // and their addresses in a table at 0x40.
    var off: usize = 0x2000;
    var t: usize = 0x40;
    for (0..64) |_| {
        std.mem.writeInt(u32, img[t..][0..4], base + @as(u32, @intCast(off)), .little);
        t += 4;
        for (0..8) |k| img[off + k] = 'a' + rand.uintLessThan(u8, 26);
        off += 12;
    }
    for (0..16) |k| {
        const f = 0x1000 + 0x40 * k;
        std.mem.writeInt(u32, img[f..][0..4], 0xe92d_4010, .little);
        std.mem.writeInt(u32, img[t..][0..4], base + @as(u32, @intCast(f)), .little);
        t += 4;
    }
    return img;
}

test "an x86 ROM is placed by its reset vector" {
    var rom: [0x20000]u8 = @splat(0xff);
    rom[rom.len - 16] = 0xeb;
    const regions = [_]Region{ .{ .base = 0, .size = 128 << 20, .ram = true }, .{ .base = 0xfffe_0000, .size = 0x20000, .ram = false, .load = true } };
    const r = try find(testing.allocator, &rom, .any, &regions);
    try testing.expectEqual(Method.reset_vector, r.method);
    try testing.expectEqual(@as(?u64, 0xfffe_0000), r.base);
    // Not on a machine with nothing at the top of 4 GiB.
    const low = try find(testing.allocator, &rom, .any, regions[0..1]);
    try testing.expect(low.method != .reset_vector);
}

test "pointers to strings and prologues find the base" {
    const regions = [_]Region{
        .{ .base = 0, .size = 1 << 20, .ram = false },
        .{ .base = 0x4000_0000, .size = 256 << 20, .ram = true, .load = true },
    };
    for ([_]u32{ 0x0, 0x4001_0000, 0x4123_4000 }) |base| {
        const img = try synthetic(testing.allocator, base);
        defer testing.allocator.free(img);
        const r = try find(testing.allocator, img, .arm, &regions);
        try testing.expectEqual(Method.pointers, r.method);
        try testing.expectEqual(@as(?u64, base), r.base);
        try testing.expectEqual(80, r.top()[0].score);
    }
}

test "random data has no clear base" {
    const regions = [_]Region{
        .{ .base = 0, .size = 1 << 20, .ram = false },
        .{ .base = 0x2000_0000, .size = 256 << 10, .ram = true },
    };
    const img = try testing.allocator.alloc(u8, 64 << 10);
    defer testing.allocator.free(img);
    var prng = std.Random.DefaultPrng.init(42);
    prng.random().bytes(img);
    for ([_]Arch{ .thumb, .arm, .mips_be, .riscv32, .a64, .any }) |a| {
        const r = try find(testing.allocator, img, a, &regions);
        try testing.expect(r.base == null);
    }
}

test "a Cortex-M vector table narrows the bases" {
    const regions = [_]Region{
        .{ .base = 0x0800_0000, .size = 1 << 20, .ram = false, .load = true },
        .{ .base = 0x2000_0000, .size = 64 << 10, .ram = true },
    };
    const img = try testing.allocator.alloc(u8, 0x800);
    defer testing.allocator.free(img);
    @memset(img, 0);
    std.mem.writeInt(u32, img[0..4], 0x2001_0000, .little);
    for (1..7) |i| std.mem.writeInt(u32, img[4 * i ..][0..4], 0x0800_0401, .little);
    std.mem.writeInt(u16, img[0x400..][0..2], 0xb510, .little); // push {r4, lr}
    const r = try find(testing.allocator, img, .thumb, &regions);
    try testing.expectEqual(Method.vector_table, r.method);
    try testing.expectEqual(@as(?u64, 0x0800_0000), r.base);
}

test "Linux headers say where they go" {
    const regions = [_]Region{.{ .base = 0x4000_0000, .size = 256 << 20, .ram = true, .load = true }};
    var img = [_]u8{0} ** 0x40;
    @memcpy(img[0x38..0x3c], "ARM\x64");
    var r = try find(testing.allocator, &img, .a64, &regions);
    try testing.expectEqual(@as(?u64, 0x4020_0000), r.base);
    @memset(&img, 0);
    std.mem.writeInt(u32, img[0x24..0x28], 0x016f_2818, .little);
    r = try find(testing.allocator, &img, .arm, &regions);
    try testing.expectEqual(@as(?u64, 0x4001_0000), r.base);
    try testing.expectEqual(Method.linux_header, r.method);
}

test "a Thumb-2 movw/movt pair is a pointer" {
    // movw r1, #0x16be; movt r1, #0x800 (from a test image's listing).
    const code = [_]u8{ 0x41, 0xf2, 0xbe, 0x61, 0xc0, 0xf6, 0x00, 0x01 };
    const lo = thumbMov(code[0..4], 0xf240).?;
    try testing.expectEqual(0x16be, lo.imm);
    try testing.expectEqual(1, lo.rd);
    try testing.expectEqual(0x800, thumbMov(code[4..8], 0xf2c0).?.imm);
    var ptrs: std.ArrayList(u64) = .empty;
    defer ptrs.deinit(testing.allocator);
    const regions = [_]Region{.{ .base = 0x0800_0000, .size = 1 << 20, .ram = false }};
    try findPointers(testing.allocator, &code, .thumb, &regions, &ptrs);
    try testing.expect(std.mem.indexOfScalar(u64, ptrs.items, 0x0800_16be) != null);
}

test "the prologue patterns are what the disassemblers call them" {
    // Each pattern checked above, by encoding: push {r4, lr} (Thumb and
    // ARM), stp x29, x30, [sp, #-16]!, addiu sp, sp, -32, addi sp, sp, -16.
    try testing.expectEqual(THUMB, prologue(&.{ 0x10, 0xb5, 0, 0 }, 0, .thumb));
    try testing.expectEqual(CODE, prologue(&.{ 0x10, 0x40, 0x2d, 0xe9 }, 0, .arm));
    try testing.expectEqual(CODE, prologue(&.{ 0xfd, 0x7b, 0xbf, 0xa9 }, 0, .a64));
    try testing.expectEqual(CODE, prologue(&.{ 0x27, 0xbd, 0xff, 0xe0 }, 0, .mips_be));
    try testing.expectEqual(CODE, prologue(&.{ 0x13, 0x01, 0x01, 0xff }, 0, .riscv32));
    try testing.expectEqual(CODE, prologue(&.{ 0x41, 0x11, 0, 0 }, 0, .riscv32)); // c.addi sp, -16
    try testing.expectEqual(0, prologue(&.{ 0x13, 0x01, 0x01, 0x01 }, 0, .riscv32)); // addi sp, sp, 16
}
