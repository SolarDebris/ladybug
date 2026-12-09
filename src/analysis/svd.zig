//! CMSIS-SVD, read just far enough to name things (PLAN.md M27 AG-2/AG-3):
//! the device's CPU, and each peripheral's base, size, interrupts,
//! registers (their offsets, widths and reset values) and fields.
//!
//! An SVD is XML. This is a purpose-built reader rather than a dependency:
//! the elements SVD uses are plain (no namespaces that matter, no mixed
//! content worth keeping), so a small tokenizer that builds a tree of
//! elements with their text is all it takes. It skips the prolog,
//! comments, processing instructions and a DOCTYPE, keeps CDATA as text,
//! and decodes the five predefined entities and numeric references.
//!
//! What SVD features are followed: `derivedFrom` on a peripheral (the
//! registers, size and group of the one named, unless it has its own),
//! `dim`/`dimIncrement`/`dimIndex` arrays of registers and clusters
//! (`NAME%s` and `NAME[%s]`), clusters (flattened: `CLUSTER_REG` at the
//! cluster's offset plus the register's), fields as `bitOffset`+`bitWidth`,
//! `lsb`+`msb` or `bitRange` `[msb:lsb]`, and the device's default register
//! `size` and `resetValue`. Not followed: `derivedFrom` on a register or a
//! cluster, enumerated values, and `alternateRegister`s (kept as further
//! registers at the same offset; `find` returns the first).

const std = @import("std");
const Allocator = std.mem.Allocator;

/// `base + i * stride`, or null past 2^64.
const entryAt = @import("../core/cursor.zig").entry;

// -- XML ------------------------------------------------------------------------

pub const Node = struct {
    name: []const u8,
    /// The raw attribute text (`derivedFrom="TIM2"`); `attr` reads it.
    attrs: []const u8 = "",
    text: []const u8 = "",
    children: []Node = &.{},

    pub fn child(self: *const Node, name: []const u8) ?*const Node {
        for (self.children) |*c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }

    /// The trimmed text of a child element, or null.
    pub fn get(self: *const Node, name: []const u8) ?[]const u8 {
        const c = self.child(name) orelse return null;
        return std.mem.trim(u8, c.text, " \t\r\n");
    }

    pub fn attr(self: *const Node, name: []const u8) ?[]const u8 {
        var rest = self.attrs;
        while (std.mem.indexOf(u8, rest, name)) |i| {
            const after = rest[i + name.len ..];
            const before_ok = i == 0 or std.ascii.isWhitespace(rest[i - 1]);
            var j: usize = 0;
            while (j < after.len and std.ascii.isWhitespace(after[j])) j += 1;
            if (before_ok and j < after.len and after[j] == '=') {
                j += 1;
                while (j < after.len and std.ascii.isWhitespace(after[j])) j += 1;
                if (j < after.len and (after[j] == '"' or after[j] == '\'')) {
                    const q = after[j];
                    const end = std.mem.indexOfScalarPos(u8, after, j + 1, q) orelse return null;
                    return after[j + 1 .. end];
                }
            }
            rest = after;
        }
        return null;
    }
};

pub const XmlError = error{ BadXml, OutOfMemory };

/// Parse `text` into a tree of elements, allocated in `a` (an arena: the
/// tree is freed with it). Returns the root element.
pub fn parseXml(a: Allocator, text: []const u8) XmlError!Node {
    var p = XmlParser{ .a = a, .s = text };
    p.skipMisc();
    const root = try p.element();
    return root;
}

const XmlParser = struct {
    a: Allocator,
    s: []const u8,
    i: usize = 0,
    depth: u32 = 0,

    fn startsWith(self: *XmlParser, lit: []const u8) bool {
        return std.mem.startsWith(u8, self.s[self.i..], lit);
    }

    fn skipPast(self: *XmlParser, lit: []const u8) XmlError!void {
        const k = std.mem.indexOfPos(u8, self.s, self.i, lit) orelse return error.BadXml;
        self.i = k + lit.len;
    }

    /// Whitespace, `<?...?>`, comments and a DOCTYPE, before the root.
    fn skipMisc(self: *XmlParser) void {
        while (true) {
            while (self.i < self.s.len and std.ascii.isWhitespace(self.s[self.i])) self.i += 1;
            if (self.startsWith("<?")) {
                self.skipPast("?>") catch return;
            } else if (self.startsWith("<!--")) {
                self.skipPast("-->") catch return;
            } else if (self.startsWith("<!")) {
                self.skipPast(">") catch return;
            } else return;
        }
    }

    fn element(self: *XmlParser) XmlError!Node {
        self.depth += 1;
        defer self.depth -= 1;
        if (self.depth > 64) return error.BadXml;
        if (!self.startsWith("<")) return error.BadXml;
        self.i += 1;
        const name_start = self.i;
        while (self.i < self.s.len and !std.ascii.isWhitespace(self.s[self.i]) and self.s[self.i] != '>' and self.s[self.i] != '/') self.i += 1;
        var node = Node{ .name = self.s[name_start..self.i] };
        if (node.name.len == 0) return error.BadXml;
        const attr_start = self.i;
        // To the end of the tag, minding quoted attribute values.
        var quote: u8 = 0;
        while (self.i < self.s.len) : (self.i += 1) {
            const ch = self.s[self.i];
            if (quote != 0) {
                if (ch == quote) quote = 0;
            } else if (ch == '"' or ch == '\'') {
                quote = ch;
            } else if (ch == '>') break;
        }
        if (self.i >= self.s.len) return error.BadXml;
        const self_closing = self.s[self.i - 1] == '/';
        node.attrs = self.s[attr_start .. self.i - @intFromBool(self_closing)];
        self.i += 1;
        if (self_closing) return node;

        var kids: std.ArrayList(Node) = .empty;
        var text: std.ArrayList(u8) = .empty;
        while (true) {
            if (self.i >= self.s.len) return error.BadXml;
            if (self.startsWith("</")) {
                self.i += 2;
                const end = std.mem.indexOfScalarPos(u8, self.s, self.i, '>') orelse return error.BadXml;
                const close = std.mem.trim(u8, self.s[self.i..end], " \t\r\n");
                if (!std.mem.eql(u8, close, node.name)) return error.BadXml;
                self.i = end + 1;
                break;
            } else if (self.startsWith("<!--")) {
                try self.skipPast("-->");
            } else if (self.startsWith("<![CDATA[")) {
                const from = self.i + 9;
                try self.skipPast("]]>");
                try text.appendSlice(self.a, self.s[from .. self.i - 3]);
            } else if (self.startsWith("<?")) {
                try self.skipPast("?>");
            } else if (self.startsWith("<")) {
                try kids.append(self.a, try self.element());
            } else {
                const from = self.i;
                while (self.i < self.s.len and self.s[self.i] != '<') self.i += 1;
                try decodeText(self.a, &text, self.s[from..self.i]);
            }
        }
        node.children = try kids.toOwnedSlice(self.a);
        node.text = try text.toOwnedSlice(self.a);
        return node;
    }
};

fn decodeText(a: Allocator, out: *std.ArrayList(u8), raw: []const u8) !void {
    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '&') if (std.mem.indexOfScalarPos(u8, raw, i, ';')) |semi| {
            const ent = raw[i + 1 .. semi];
            const ch: ?u21 = if (std.mem.eql(u8, ent, "amp")) '&' else if (std.mem.eql(u8, ent, "lt")) '<' else if (std.mem.eql(u8, ent, "gt")) '>' else if (std.mem.eql(u8, ent, "quot")) '"' else if (std.mem.eql(u8, ent, "apos")) '\'' else if (ent.len > 1 and ent[0] == '#')
                (if (ent[1] == 'x') std.fmt.parseInt(u21, ent[2..], 16) catch null else std.fmt.parseInt(u21, ent[1..], 10) catch null)
            else
                null;
            if (ch) |c| {
                var buf: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(c, &buf) catch 0;
                try out.appendSlice(a, buf[0..n]);
                i = semi + 1;
                continue;
            }
        };
        try out.append(a, raw[i]);
        i += 1;
    }
}

// -- SVD ------------------------------------------------------------------------

pub const Field = struct {
    name: []const u8,
    lsb: u8,
    width: u8,

    pub fn mask(self: Field) u64 {
        const w: u8 = self.width;
        const m: u64 = if (w >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(w)) - 1;
        return m << @intCast(self.lsb);
    }
};

pub const Register = struct {
    name: []const u8,
    offset: u64,
    /// In bits.
    size: u32 = 32,
    reset: u64 = 0,
    access: ?[]const u8 = null,
    fields: []Field = &.{},

    pub fn bytes(self: Register) u64 {
        return @max(1, self.size / 8);
    }
};

pub const Interrupt = struct { name: []const u8, value: u32 };

pub const Peripheral = struct {
    name: []const u8,
    group: ?[]const u8 = null,
    base: u64,
    size: u64,
    derived_from: ?[]const u8 = null,
    registers: []Register = &.{},
    interrupts: []Interrupt = &.{},

    /// The register at `offset`, if any.
    pub fn register(self: *const Peripheral, offset: u64) ?*const Register {
        for (self.registers) |*r| if (offset >= r.offset and offset - r.offset < r.bytes()) return r;
        return null;
    }
};

pub const Cpu = struct {
    /// SVD's name: CM0, CM0PLUS, CM3, CM4, CM7, CM33, ...
    name: []const u8,
    fpu: bool = false,
    nvic_prio_bits: ?u8 = null,
};

pub const Device = struct {
    arena: std.heap.ArenaAllocator,
    name: []const u8 = "",
    cpu: ?Cpu = null,
    /// Sorted by base address.
    peripherals: []Peripheral = &.{},

    pub fn deinit(self: *Device) void {
        self.arena.deinit();
    }

    pub const Hit = struct {
        peripheral: *const Peripheral,
        register: ?*const Register,
        offset: u64,
    };

    /// What `addr` is: the peripheral whose window holds it, and the
    /// register there if the SVD names one.
    pub fn find(self: *const Device, addr: u64) ?Hit {
        // The last peripheral starting at or below addr that holds it;
        // windows may overlap (a derived peripheral sharing one), so
        // look back a little.
        var lo: usize = 0;
        var hi: usize = self.peripherals.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (self.peripherals[mid].base <= addr) lo = mid + 1 else hi = mid;
        }
        var i = lo;
        var best: ?Hit = null;
        while (i > 0) {
            i -= 1;
            const p = &self.peripherals[i];
            if (addr - p.base >= p.size) {
                if (lo - i > 8) break;
                continue;
            }
            const off = addr - p.base;
            const hit = Hit{ .peripheral = p, .register = p.register(off), .offset = off };
            if (hit.register != null) return hit;
            if (best == null) best = hit;
        }
        return best;
    }

    /// The peripheral named `name`.
    pub fn peripheral(self: *const Device, name: []const u8) ?*const Peripheral {
        for (self.peripherals) |*p| if (std.ascii.eqlIgnoreCase(p.name, name)) return p;
        return null;
    }

    /// The ladybug `cpu` for the SVD's CPU name (docs/machine-file.md).
    pub fn ladybugCpu(self: *const Device) ?[]const u8 {
        const c = self.cpu orelse return null;
        const table = [_][2][]const u8{
            .{ "CM0", "cortex-m0" },     .{ "CM0PLUS", "cortex-m0+" }, .{ "CM0+", "cortex-m0+" },
            .{ "CM1", "cortex-m1" },     .{ "CM3", "cortex-m3" },      .{ "CM4", "cortex-m4" },
            .{ "CM7", "cortex-m7" },     .{ "CM23", "cortex-m23" },    .{ "CM33", "cortex-m33" },
            .{ "CM55", "cortex-m55" },   .{ "SC000", "cortex-m0" },    .{ "SC300", "cortex-m3" },
        };
        for (table) |t| if (std.ascii.eqlIgnoreCase(c.name, t[0])) return t[1];
        return null;
    }
};

pub const Error = error{
    BadXml,
    NotSvd,
    /// `dim` arrays (nested clusters multiply) expanding past
    /// `MAX_INSTANCES` registers and cluster instances.
    TooManyRegisters,
    OutOfMemory,
};

/// The most registers and cluster instances one SVD may expand to: far
/// past any real part's (tens of thousands), and a bound on what three
/// nested `dim` 1024 clusters (a 582-byte file asking for 2^30) can cost.
pub const MAX_INSTANCES: usize = 1 << 18;

/// A number from the file as a register size in bits, or `default` when it
/// is missing, unparseable or does not fit.
fn sizeOr(text: ?[]const u8, default: u32) u32 {
    const t = text orelse return default;
    return std.math.cast(u32, parseNumber(t) orelse return default) orelse default;
}

/// A number as SVD writes one: decimal, `0x` hex, or `#` binary (an `x`
/// in a binary number, "don't care", reads as 0).
pub fn parseNumber(text: []const u8) ?u64 {
    const t = std.mem.trim(u8, text, " \t\r\n");
    if (t.len == 0) return null;
    if (t[0] == '#') {
        var v: u64 = 0;
        for (t[1..]) |c| {
            v = (v << 1) | @as(u64, switch (c) {
                '0', 'x', 'X' => 0,
                '1' => 1,
                else => return null,
            });
        }
        return v;
    }
    if (t.len > 2 and t[0] == '0' and (t[1] == 'x' or t[1] == 'X')) return std.fmt.parseInt(u64, t[2..], 16) catch null;
    if (t.len > 2 and t[0] == '0' and (t[1] == 'b' or t[1] == 'B')) return std.fmt.parseInt(u64, t[2..], 2) catch null;
    return std.fmt.parseInt(u64, t, 10) catch null;
}

/// Read an SVD document. Everything the `Device` holds lives in its arena.
pub fn parse(gpa: Allocator, text: []const u8) Error!Device {
    var dev = Device{ .arena = std.heap.ArenaAllocator.init(gpa) };
    errdefer dev.deinit();
    const a = dev.arena.allocator();
    const root = parseXml(a, text) catch |e| return e;
    if (!std.mem.eql(u8, root.name, "device")) return error.NotSvd;
    dev.name = root.get("name") orelse "";
    if (root.child("cpu")) |c| {
        dev.cpu = .{
            .name = c.get("name") orelse "",
            .fpu = if (c.get("fpuPresent")) |f| std.mem.eql(u8, f, "true") or std.mem.eql(u8, f, "1") else false,
            .nvic_prio_bits = if (c.get("nvicPrioBits")) |n| @intCast(@min(8, parseNumber(n) orelse 0)) else null,
        };
    }
    const defaults = Defaults{
        .size = sizeOr(root.get("size"), 32),
        .reset = if (root.get("resetValue")) |s| parseNumber(s) orelse 0 else 0,
    };
    const periphs = root.child("peripherals") orelse return error.NotSvd;
    var list: std.ArrayList(Peripheral) = .empty;
    var budget: usize = MAX_INSTANCES;
    for (periphs.children) |*pn| {
        if (!std.mem.eql(u8, pn.name, "peripheral")) continue;
        try list.append(a, try readPeripheral(a, pn, defaults, &budget));
    }
    // derivedFrom: the base's registers (and size and group) where the
    // derived one gives none.
    for (list.items) |*p| {
        const from = p.derived_from orelse continue;
        for (list.items) |*base| {
            if (!std.mem.eql(u8, base.name, from)) continue;
            if (p.registers.len == 0) p.registers = base.registers;
            if (p.size == 0) p.size = base.size;
            if (p.group == null) p.group = base.group;
            break;
        }
    }
    for (list.items) |*p| if (p.size == 0) {
        // No address block: as far as the registers reach, at least 1 KiB.
        var end: u64 = 0x400;
        for (p.registers) |r| end = @max(end, r.offset +| r.bytes());
        p.size = end;
    };
    std.mem.sort(Peripheral, list.items, {}, struct {
        fn lt(_: void, x: Peripheral, y: Peripheral) bool {
            return x.base < y.base;
        }
    }.lt);
    dev.peripherals = try list.toOwnedSlice(a);
    return dev;
}

const Defaults = struct { size: u32, reset: u64 };

fn readPeripheral(a: Allocator, pn: *const Node, d: Defaults, budget: *usize) Error!Peripheral {
    var p = Peripheral{
        .name = pn.get("name") orelse "",
        .group = pn.get("groupName"),
        .base = parseNumber(pn.get("baseAddress") orelse "0") orelse 0,
        .size = 0,
        .derived_from = pn.attr("derivedFrom"),
    };
    const pd = Defaults{
        .size = sizeOr(pn.get("size"), d.size),
        .reset = if (pn.get("resetValue")) |s| parseNumber(s) orelse d.reset else d.reset,
    };
    var ints: std.ArrayList(Interrupt) = .empty;
    for (pn.children) |*c| {
        if (std.mem.eql(u8, c.name, "addressBlock")) {
            const off = parseNumber(c.get("offset") orelse "0") orelse 0;
            const size = parseNumber(c.get("size") orelse "0") orelse 0;
            p.size = @max(p.size, off +| size);
        } else if (std.mem.eql(u8, c.name, "interrupt")) {
            // An interrupt number past 32 bits is no interrupt: skipped.
            const value = std.math.cast(u32, parseNumber(c.get("value") orelse "0") orelse 0) orelse continue;
            try ints.append(a, .{ .name = c.get("name") orelse "", .value = value });
        }
    }
    p.interrupts = try ints.toOwnedSlice(a);
    if (pn.child("registers")) |rs| {
        var regs: std.ArrayList(Register) = .empty;
        try readRegisters(a, rs, "", 0, pd, &regs, budget);
        std.mem.sort(Register, regs.items, {}, struct {
            fn lt(_: void, x: Register, y: Register) bool {
                return x.offset < y.offset;
            }
        }.lt);
        p.registers = try regs.toOwnedSlice(a);
    }
    return p;
}

/// The registers under `parent` (a `<registers>` or a `<cluster>`), each
/// `dim` array expanded, at `base` plus their own offsets.
/// `budget` is what is left of `MAX_INSTANCES`: every register and every
/// cluster instance takes one.
fn readRegisters(a: Allocator, parent: *const Node, prefix: []const u8, base: u64, d: Defaults, out: *std.ArrayList(Register), budget: *usize) Error!void {
    for (parent.children) |*n| {
        const is_reg = std.mem.eql(u8, n.name, "register");
        const is_cluster = std.mem.eql(u8, n.name, "cluster");
        if (!is_reg and !is_cluster) continue;
        const name = n.get("name") orelse continue;
        const off = parseNumber(n.get("addressOffset") orelse "0") orelse 0;
        const dim: u64 = if (n.get("dim")) |x| @min(parseNumber(x) orelse 1, 1024) else 1;
        const inc: u64 = if (n.get("dimIncrement")) |x| parseNumber(x) orelse 0 else 0;
        var idx = DimIndex.init(n.get("dimIndex"));
        const cd = Defaults{
            .size = sizeOr(n.get("size"), d.size),
            .reset = if (n.get("resetValue")) |s| parseNumber(s) orelse d.reset else d.reset,
        };
        for (0..@intCast(dim)) |k| {
            if (budget.* == 0) return error.TooManyRegisters;
            budget.* -= 1;
            var ibuf: [24]u8 = undefined;
            const index = idx.next(k, &ibuf);
            const one = try expandName(a, prefix, name, if (dim > 1 or std.mem.indexOf(u8, name, "%s") != null) index else null);
            // An address past 2^64 is not one: that instance is dropped.
            const at = std.math.add(u64, base, entryAt(off, k, inc) orelse continue) catch continue;
            if (is_cluster) {
                const pre = try std.fmt.allocPrint(a, "{s}_", .{one});
                try readRegisters(a, n, pre, at, cd, out, budget);
            } else {
                try out.append(a, .{
                    .name = one,
                    .offset = at,
                    .size = cd.size,
                    .reset = cd.reset,
                    .access = n.get("access"),
                    .fields = if (n.child("fields")) |fs| try readFields(a, fs) else &.{},
                });
            }
        }
    }
}

/// `dimIndex`: a list (`A,B,C`), a range (`0-3`), or absent (0, 1, ...).
const DimIndex = struct {
    list: ?[]const u8,
    range_lo: ?u64 = null,
    pos: usize = 0,

    fn init(text: ?[]const u8) DimIndex {
        var d = DimIndex{ .list = text };
        if (text) |t| if (std.mem.indexOfScalar(u8, t, '-')) |dash| if (std.mem.indexOfScalar(u8, t, ',') == null) {
            d.range_lo = parseNumber(t[0..dash]);
            if (d.range_lo != null) d.list = null;
        };
        return d;
    }

    fn next(self: *DimIndex, k: usize, buf: []u8) []const u8 {
        if (self.list) |l| {
            var it = std.mem.splitScalar(u8, l, ',');
            var i: usize = 0;
            while (it.next()) |w| : (i += 1) if (i == k) return std.mem.trim(u8, w, " \t\r\n");
        }
        return std.fmt.bufPrint(buf, "{d}", .{(self.range_lo orelse 0) +| k}) catch "";
    }
};

fn expandName(a: Allocator, prefix: []const u8, name: []const u8, index: ?[]const u8) ![]const u8 {
    var body: []const u8 = name;
    if (index) |ix| {
        if (std.mem.indexOf(u8, name, "[%s]")) |at| {
            body = try std.fmt.allocPrint(a, "{s}{s}{s}", .{ name[0..at], ix, name[at + 4 ..] });
        } else if (std.mem.indexOf(u8, name, "%s")) |at| {
            body = try std.fmt.allocPrint(a, "{s}{s}{s}", .{ name[0..at], ix, name[at + 2 ..] });
        } else body = try std.fmt.allocPrint(a, "{s}{s}", .{ name, ix });
    }
    if (prefix.len == 0) return body;
    return std.fmt.allocPrint(a, "{s}{s}", .{ prefix, body });
}

fn readFields(a: Allocator, fs: *const Node) ![]Field {
    var out: std.ArrayList(Field) = .empty;
    for (fs.children) |*f| {
        if (!std.mem.eql(u8, f.name, "field")) continue;
        const name = f.get("name") orelse continue;
        var lsb: u64 = 0;
        var width: u64 = 1;
        if (f.get("bitOffset")) |o| {
            lsb = parseNumber(o) orelse 0;
            width = parseNumber(f.get("bitWidth") orelse "1") orelse 1;
        } else if (f.get("lsb")) |l| {
            lsb = parseNumber(l) orelse 0;
            const msb = parseNumber(f.get("msb") orelse l) orelse lsb;
            width = if (msb >= lsb) (msb - lsb) +| 1 else 1;
        } else if (f.get("bitRange")) |r| {
            // [msb:lsb]
            const t = std.mem.trim(u8, r, "[] \t\r\n");
            const colon = std.mem.indexOfScalar(u8, t, ':') orelse continue;
            const msb = parseNumber(t[0..colon]) orelse continue;
            lsb = parseNumber(t[colon + 1 ..]) orelse continue;
            width = if (msb >= lsb) (msb - lsb) +| 1 else 1;
        }
        if (lsb >= 64 or width == 0 or width > 64) continue;
        try out.append(a, .{ .name = name, .lsb = @intCast(lsb), .width = @intCast(width) });
    }
    return out.toOwnedSlice(a);
}

/// The fields of `reg` that overlap `mask`, as `NAME` or `NAME[3:0]`
/// joined by `|`, into `buf`.
pub fn fieldNames(reg: *const Register, mask: u64, buf: []u8) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    var first = true;
    for (reg.fields) |f| {
        if (f.mask() & mask == 0) continue;
        if (!first) w.writeByte('|') catch break;
        first = false;
        w.writeAll(f.name) catch break;
    }
    return w.buffered();
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const sample =
    \\<?xml version="1.0" encoding="utf-8"?>
    \\<!-- a trimmed device in the shape of ST's and Nordic's files -->
    \\<device schemaVersion="1.1" xmlns:xs="http://www.w3.org/2001/XMLSchema-instance">
    \\  <name>TESTDEV</name>
    \\  <cpu><name>CM4</name><fpuPresent>true</fpuPresent><nvicPrioBits>4</nvicPrioBits></cpu>
    \\  <size>0x20</size><resetValue>0x0</resetValue>
    \\  <peripherals>
    \\    <peripheral>
    \\      <name>USART1</name><groupName>USART</groupName>
    \\      <baseAddress>0x40011000</baseAddress>
    \\      <addressBlock><offset>0x0</offset><size>0x400</size><usage>registers</usage></addressBlock>
    \\      <interrupt><name>USART1</name><description>USART1 &amp; global</description><value>37</value></interrupt>
    \\      <registers>
    \\        <register>
    \\          <name>SR</name><addressOffset>0x0</addressOffset><resetValue>0x00C0</resetValue>
    \\          <fields>
    \\            <field><name>TXE</name><bitOffset>7</bitOffset><bitWidth>1</bitWidth></field>
    \\            <field><name>RXNE</name><lsb>5</lsb><msb>5</msb></field>
    \\            <field><name>CTS</name><bitRange>[9:9]</bitRange></field>
    \\          </fields>
    \\        </register>
    \\        <register><name>DR</name><addressOffset>0x4</addressOffset><size>16</size></register>
    \\        <register>
    \\          <dim>3</dim><dimIncrement>4</dimIncrement><dimIndex>1-3</dimIndex>
    \\          <name>CR%s</name><addressOffset>0xC</addressOffset>
    \\        </register>
    \\      </registers>
    \\    </peripheral>
    \\    <peripheral derivedFrom="USART1">
    \\      <name>USART2</name><baseAddress>0x40004400</baseAddress>
    \\      <interrupt><name>USART2</name><value>38</value></interrupt>
    \\    </peripheral>
    \\    <peripheral>
    \\      <name>DMA</name><baseAddress>0x40026000</baseAddress>
    \\      <registers>
    \\        <cluster>
    \\          <dim>2</dim><dimIncrement>0x18</dimIncrement>
    \\          <name>S[%s]</name><addressOffset>0x10</addressOffset>
    \\          <register><name>CR</name><addressOffset>0x0</addressOffset></register>
    \\          <register><name>NDTR</name><addressOffset>0x4</addressOffset></register>
    \\        </cluster>
    \\        <register><name>LISR</name><addressOffset>0x0</addressOffset><![CDATA[]]></register>
    \\      </registers>
    \\    </peripheral>
    \\  </peripherals>
    \\</device>
;

test "an SVD: CPU, peripherals, derivedFrom, dim, clusters, the three field forms" {
    var d = try parse(testing.allocator, sample);
    defer d.deinit();
    try testing.expectEqualStrings("TESTDEV", d.name);
    try testing.expectEqualStrings("cortex-m4", d.ladybugCpu().?);
    try testing.expect(d.cpu.?.fpu);
    try testing.expectEqual(4, d.cpu.?.nvic_prio_bits.?);
    try testing.expectEqual(3, d.peripherals.len);
    // Sorted by base: USART2 first.
    try testing.expectEqualStrings("USART2", d.peripherals[0].name);

    const sr = d.find(0x4001_1000).?;
    try testing.expectEqualStrings("USART1", sr.peripheral.name);
    try testing.expectEqualStrings("SR", sr.register.?.name);
    try testing.expectEqual(0xc0, sr.register.?.reset);
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("TXE", fieldNames(sr.register.?, 0x80, &buf));
    try testing.expectEqualStrings("RXNE|CTS", fieldNames(sr.register.?, 0x220, &buf));
    try testing.expectEqual(37, sr.peripheral.interrupts[0].value);

    // A 16-bit register covers two bytes.
    try testing.expectEqualStrings("DR", d.find(0x4001_1005).?.register.?.name);
    try testing.expect(d.find(0x4001_1006).?.register == null);
    // dim with a range index.
    try testing.expectEqualStrings("CR2", d.find(0x4001_1010).?.register.?.name);
    try testing.expectEqualStrings("CR3", d.find(0x4001_1014).?.register.?.name);
    // derivedFrom: USART2 has USART1's registers at its own base.
    const usart2 = d.find(0x4000_4400).?;
    try testing.expectEqualStrings("USART2", usart2.peripheral.name);
    try testing.expectEqualStrings("SR", usart2.register.?.name);
    try testing.expectEqual(0x400, usart2.peripheral.size);
    try testing.expectEqual(38, usart2.peripheral.interrupts[0].value);
    // Clusters flattened, a dim'd cluster with [%s].
    try testing.expectEqualStrings("S1_NDTR", d.find(0x4002_6000 + 0x10 + 0x18 + 4).?.register.?.name);
    try testing.expectEqualStrings("LISR", d.find(0x4002_6000).?.register.?.name);
    // Outside every window.
    try testing.expect(d.find(0x5000_0000) == null);
}

test "SVD numbers and malformed XML" {
    try testing.expectEqual(0x1f, parseNumber("0x1F").?);
    try testing.expectEqual(10, parseNumber(" 10 ").?);
    try testing.expectEqual(5, parseNumber("#101").?);
    try testing.expectEqual(4, parseNumber("#1x0").?);
    try testing.expect(parseNumber("zz") == null);
    try testing.expectError(error.BadXml, parse(testing.allocator, "<device><name>x</nam></device>"));
    try testing.expectError(error.BadXml, parse(testing.allocator, "<device><name>x"));
    try testing.expectError(error.NotSvd, parse(testing.allocator, "<html></html>"));
}

fn wrapPeripheral(comptime body: []const u8) []const u8 {
    return "<device><name>D</name><peripherals><peripheral><name>P</name><baseAddress>0x40000000</baseAddress>" ++ body ++ "</peripheral></peripherals></device>";
}

test "numbers too large for their field are not a panic (M32 BUG-3)" {
    const max = "0xffffffffffffffff";
    const cases = [_][]const u8{
        "<device><name>D</name><size>0x100000000</size><peripherals><peripheral><name>P</name></peripheral></peripherals></device>",
        wrapPeripheral("<size>0x100000000</size><registers><register><name>R</name></register></registers>"),
        wrapPeripheral("<registers><register><name>R</name><size>" ++ max ++ "</size></register></registers>"),
        wrapPeripheral("<interrupt><name>I</name><value>0x100000000</value></interrupt>"),
        wrapPeripheral("<addressBlock><offset>" ++ max ++ "</offset><size>0x10</size></addressBlock>"),
        wrapPeripheral("<registers><register><name>R</name><addressOffset>" ++ max ++ "</addressOffset></register></registers>"),
        wrapPeripheral("<registers><register><name>R</name><dim>4</dim><dimIncrement>" ++ max ++ "</dimIncrement><dimIndex>" ++ max ++ "-3</dimIndex></register></registers>"),
        wrapPeripheral("<registers><register><name>R</name><fields><field><name>F</name><lsb>0</lsb><msb>" ++ max ++ "</msb></field></fields></register></registers>"),
        wrapPeripheral("<registers><register><name>R</name><fields><field><name>F</name><bitRange>[" ++ max ++ ":0]</bitRange></field></fields></register></registers>"),
    };
    for (cases) |text| {
        var d = try parse(testing.allocator, text);
        defer d.deinit();
        _ = d.find(0x4000_0000);
        _ = d.find(std.math.maxInt(u64));
    }
}

test "nested dim clusters stop at the expansion budget (M32 BUG-3)" {
    // Three clusters of 1024, one register: 2^30 registers from 400 bytes.
    const c = "<dim>1024</dim><dimIncrement>4</dimIncrement>";
    const text = wrapPeripheral("<registers><cluster><name>A%s</name>" ++ c ++ "<cluster><name>B%s</name>" ++ c ++
        "<cluster><name>C%s</name>" ++ c ++ "<register><name>R</name></register></cluster></cluster></cluster></registers>");
    try testing.expectError(error.TooManyRegisters, parse(testing.allocator, text));
}

test "mutated SVD files: an error or a device, never a panic" {
    const a = testing.allocator;
    const copy = try a.dupe(u8, sample);
    defer a.free(copy);
    var prng = std.Random.DefaultPrng.init(0x5fd);
    const rand = prng.random();
    const hostile = [_][]const u8{ "0xffffffffffffffff", "18446744073709551615", "4294967296", "1024", "0", "#1111", "64", "65" };
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    for (0..400) |_| {
        @memcpy(copy, sample);
        for (0..1 + rand.uintLessThan(usize, 2)) |_| copy[rand.uintLessThan(usize, copy.len)] = "0123456789xX#<>/-[]:%s"[rand.uintLessThan(usize, 22)];
        // A number (the text of a leaf element) replaced by a hostile one.
        buf.clearRetainingCapacity();
        var i: usize = 0;
        var n: usize = 0;
        const pick = rand.uintLessThan(usize, 40);
        while (i < copy.len) {
            if (copy[i] == '>' and i + 1 < copy.len and std.ascii.isDigit(copy[i + 1])) {
                try buf.append(a, '>');
                i += 1;
                if (n == pick) {
                    try buf.appendSlice(a, hostile[rand.uintLessThan(usize, hostile.len)]);
                    while (i < copy.len and copy[i] != '<') i += 1;
                }
                n += 1;
                continue;
            }
            try buf.append(a, copy[i]);
            i += 1;
        }
        var d = parse(a, buf.items) catch continue;
        defer d.deinit();
        for ([_]u64{ 0, 0x4001_1000, 0x4002_6010, std.math.maxInt(u64) }) |addr| if (d.find(addr)) |h| if (h.register) |r| {
            var nb: [64]u8 = undefined;
            _ = fieldNames(r, std.math.maxInt(u64), &nb);
        };
    }
}

test "xml entities, attributes, comments" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const n = try parseXml(arena.allocator(), "<a k='v' derivedFrom = \"T&amp;\"><!-- c --><b>x &lt; y &#65;</b><c/></a>");
    try testing.expectEqualStrings("v", n.attr("k").?);
    try testing.expectEqualStrings("T&amp;", n.attr("derivedFrom").?);
    try testing.expectEqualStrings("x < y A", n.get("b").?);
    try testing.expect(n.child("c") != null);
}
