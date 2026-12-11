//! The peripheral model library (PLAN.md M28 RH-1): which ready-made model
//! `ladybug scaffold` wires in for a device the report saw, instead of a
//! stub with a register table.
//!
//! The library is files: Lua models in `plugins/lib/` and its manifest,
//! `plugins/lib/manifest.json` (`ladybug.model-library/1`,
//! docs/model-library.md). Each manifest model names its plugin and model,
//! the SVD peripheral names it matches (globs: `USART*`), the families it is
//! for, and its instances' base addresses (and interrupts) per family, which
//! is how it is matched without an SVD. This file reads the manifest, works
//! out the image's family, and matches a report window against the models.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Value = std.json.Value;
const build_options = @import("build_options");

pub const schema = "ladybug.model-library/1";

pub const Family = struct {
    id: []const u8,
    /// Lower-case strings that name it: in an SVD's device name (a prefix)
    /// or in the image's bytes (counted).
    match: []const []const u8,
    description: []const u8 = "",
    /// A memory map, for an image whose segments do not say (`"memory"`,
    /// as a machine file's).
    memory: ?Value = null,
    /// What scaffold says about the family's map (`"note"`): a mask ROM it
    /// cannot supply, say.
    note: ?[]const u8 = null,
    /// Machine-file keys a new machine of the family gets with its memory
    /// (`"machine"`): the RP2040's two cores, started at the boot ROM's
    /// vector table (PLAN.md M32 RE-6).
    machine: ?Value = null,
};

pub const Instance = struct {
    name: ?[]const u8,
    base: u64,
    irq: ?u32 = null,
    /// A device with several interrupt lines (the RP2040's TIMER, one per
    /// alarm): the machine file's `"irqs"`, as given (`irq` is then unused).
    irqs: ?Value = null,
    /// Empty: every family of its model.
    families: []const []const u8 = &.{},
    /// Merged over the model's args.
    args: ?Value = null,
};

pub const Model = struct {
    id: []const u8,
    families: []const []const u8,
    svd: []const []const u8,
    /// The plugin, absolute (resolved against the library's directory), or
    /// "builtin"; null for a model that is machine-file keys (`machine`).
    plugin: ?[]const u8,
    model: ?[]const u8,
    args: ?Value = null,
    /// Top-level machine-file keys to set (an interrupt controller, a
    /// timebase) instead of a peripheral.
    machine: ?Value = null,
    size: u64,
    instances: []const Instance,
    covers: []const u8 = "",
    leaves_out: []const u8 = "",
    /// A flash controller: the machine's flash routes guest stores to it
    /// (the memory region's `"writes"`).
    rom_writes: bool = false,
    /// The model needs a packet port (`"net": true`): its machine-file
    /// entry gets `"net": {}`, a port nothing is attached to until a link
    /// or a host backend is (the nRF52's RADIO asks it for frames).
    net: bool = false,
    /// Why the model costs time even when nothing touches it (`"idle_cost"`:
    /// a USB or Ethernet controller polling its host port every few
    /// thousand instructions); null for one that costs nothing idle.
    /// Scaffold's first round leaves such a model out unless triage says
    /// the code touches it (PLAN.md M32 RE-4).
    idle_cost: ?[]const u8 = null,

    pub fn forFamily(self: *const Model, family: []const u8) bool {
        for (self.families) |f| if (std.mem.eql(u8, f, family)) return true;
        return false;
    }
};

/// A model placed at an address: what scaffold wires in.
pub const Match = struct {
    model: *const Model,
    base: u64,
    size: u64,
    name: ?[]const u8,
    irq: ?u32,
    irqs: ?Value = null,
    /// The model's args with the instance's merged over them, as JSON.
    args: ?Value,
    /// How it matched: "svd" (the SVD's peripheral name) or "address".
    by: []const u8,
};

pub const Library = struct {
    arena: std.heap.ArenaAllocator,
    dir: []const u8,
    families: []Family,
    models: []Model,

    pub fn deinit(self: *Library) void {
        self.arena.deinit();
    }

    pub fn family(self: *const Library, id: []const u8) ?*const Family {
        for (self.families) |*f| if (std.mem.eql(u8, f.id, id)) return f;
        return null;
    }

    /// The family an SVD device name says (`STM32F429x` -> stm32f4).
    pub fn familyOfDevice(self: *const Library, device: []const u8) ?[]const u8 {
        var buf: [128]u8 = undefined;
        const low = std.ascii.lowerString(buf[0..@min(buf.len, device.len)], device[0..@min(buf.len, device.len)]);
        var best: ?[]const u8 = null;
        var best_len: usize = 0;
        for (self.families) |f| for (f.match) |m| {
            if (std.mem.startsWith(u8, low, m) and m.len > best_len) {
                best = f.id;
                best_len = m.len;
            }
        };
        return best;
    }

    /// The family the image's bytes name most often (`stm32f4xx_hal_rcc.c`
    /// in a HAL build's asserts and debug info), with the count.
    pub fn familyOfImage(self: *const Library, bytes: []const u8) ?struct { id: []const u8, count: usize, string: []const u8 } {
        var best: ?[]const u8 = null;
        var best_n: usize = 0;
        var best_s: []const u8 = "";
        for (self.families) |f| {
            var n: usize = 0;
            var which: []const u8 = "";
            for (f.match) |m| {
                const k = countIgnoreCase(bytes, m);
                if (k > 0 and which.len == 0) which = m;
                n += k;
            }
            if (n > best_n) {
                best = f.id;
                best_n = n;
                best_s = which;
            }
        }
        return if (best) |b| .{ .id = b, .count = best_n, .string = best_s } else null;
    }

    /// The models for a device window `[base, base+size)` of the part's
    /// family: by the SVD's peripheral name when there is one (placed at the
    /// window's base), else every instance the window overlaps. With no
    /// family nothing matches -- an address alone is no evidence (0x4000c000
    /// is an nRF's TEMP and a CMSDK UART) -- and `ambiguous` says whether
    /// some family's model would have.
    pub fn match(self: *const Library, a: Allocator, family_id: ?[]const u8, svd_name: ?[]const u8, base: u64, size: u64, ambiguous: *bool) ![]Match {
        var out: std.ArrayList(Match) = .empty;
        ambiguous.* = false;
        if (svd_name) |name| {
            // The SVD names it: the first model of the family whose globs do.
            const fam = family_id orelse return out.items;
            for (self.models) |*m| {
                if (!m.forFamily(fam)) continue;
                var hit = false;
                for (m.svd) |g| hit = hit or globMatch(g, name);
                if (!hit) continue;
                // The instance of that name (its interrupt, its args), if
                // the manifest has one; else the model at the window.
                var inst: ?Instance = null;
                for (m.instances) |in| {
                    if (!instanceFor(in, fam)) continue;
                    if (in.base == base or (in.name != null and std.ascii.eqlIgnoreCase(in.name.?, name))) {
                        inst = in;
                        break;
                    }
                }
                try out.append(a, .{
                    .model = m,
                    .base = base,
                    .size = if (m.size > 0) m.size else size,
                    .name = name,
                    .irq = if (inst) |in| in.irq else null,
                    .irqs = if (inst) |in| in.irqs else null,
                    .args = try mergeArgs(a, m.args, if (inst) |in| in.args else null),
                    .by = "svd",
                });
                return out.items;
            }
            return out.items;
        }
        // By address: every instance in the window.
        for (self.models) |*m| for (m.instances) |in| {
            // The instance overlaps the window: a page holding it, or a
            // window inside a large model (the FE310's mtime page in its CLINT).
            if (!(in.base < base + size and base < in.base + m.size)) continue;
            const fam = family_id orelse {
                ambiguous.* = true;
                continue;
            };
            if (!m.forFamily(fam) or !instanceFor(in, fam)) continue;
            // One model per address: the first in the manifest wins.
            var dup = false;
            for (out.items) |o| dup = dup or o.base == in.base;
            if (dup) continue;
            try out.append(a, .{
                .model = m,
                .base = in.base,
                .size = m.size,
                .name = in.name,
                .irq = in.irq,
                .irqs = in.irqs,
                .args = try mergeArgs(a, m.args, in.args),
                .by = "address",
            });
        };
        return out.items;
    }
};

pub fn instanceFor(in: Instance, fam: []const u8) bool {
    if (in.families.len == 0) return true;
    for (in.families) |f| if (std.mem.eql(u8, f, fam)) return true;
    return false;
}

pub fn mergeArgs(a: Allocator, base: ?Value, over: ?Value) !?Value {
    const o = over orelse return base;
    const b = base orelse return o;
    if (b != .object or o != .object) return o;
    var m: std.json.ObjectMap = .empty;
    var it = b.object.iterator();
    while (it.next()) |kv| try m.put(a, kv.key_ptr.*, kv.value_ptr.*);
    it = o.object.iterator();
    while (it.next()) |kv| try m.put(a, kv.key_ptr.*, kv.value_ptr.*);
    return .{ .object = m };
}

/// `*` and `?` globbing, case-insensitive (SVD names are upper case, the
/// manifest's too, but a vendor's are not always).
pub fn globMatch(pat: []const u8, s: []const u8) bool {
    if (pat.len == 0) return s.len == 0;
    if (pat[0] == '*') {
        var k: usize = 0;
        while (k <= s.len) : (k += 1) if (globMatch(pat[1..], s[k..])) return true;
        return false;
    }
    if (s.len == 0) return false;
    if (pat[0] != '?' and std.ascii.toLower(pat[0]) != std.ascii.toLower(s[0])) return false;
    return globMatch(pat[1..], s[1..]);
}

fn countIgnoreCase(hay: []const u8, needle: []const u8) usize {
    if (needle.len == 0 or hay.len < needle.len) return 0;
    var n: usize = 0;
    var i: usize = 0;
    const first = std.ascii.toLower(needle[0]);
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.ascii.toLower(hay[i]) != first) continue;
        if (std.ascii.eqlIgnoreCase(hay[i..][0..needle.len], needle)) {
            n += 1;
            i += needle.len - 1;
        }
    }
    return n;
}

// -- reading the manifest -----------------------------------------------------------

pub const LoadError = error{ NoLibrary, BadManifest } || Allocator.Error;

/// The library's directory: `explicit`, else the source tree's
/// `plugins/lib`, else the install prefix's `share/ladybug/plugins/lib`.
pub fn findDir(a: Allocator, io: Io, explicit: []const u8) ?[]const u8 {
    if (explicit.len > 0) return explicit;
    var candidates: [2]?[]const u8 = .{ std.fs.path.join(a, &.{ build_options.src_root, "plugins", "lib" }) catch null, null };
    if (std.process.executablePathAlloc(io, a)) |exe| {
        const prefix = std.fs.path.dirname(std.fs.path.dirname(exe) orelse ".") orelse ".";
        candidates[1] = std.fs.path.join(a, &.{ prefix, "share", "ladybug", "plugins", "lib" }) catch null;
    } else |_| {}
    for (candidates) |cand| if (cand) |p| {
        const m = std.fs.path.join(a, &.{ p, "manifest.json" }) catch continue;
        Io.Dir.cwd().access(io, m, .{}) catch continue;
        return p;
    };
    return null;
}

pub fn load(gpa: Allocator, io: Io, dir_in: []const u8, diag: *[]const u8) LoadError!Library {
    var lib = Library{ .arena = .init(gpa), .dir = "", .families = &.{}, .models = &.{} };
    errdefer lib.deinit();
    const a = lib.arena.allocator();
    lib.dir = Io.Dir.cwd().realPathFileAlloc(io, dir_in, a) catch try a.dupe(u8, dir_in);
    const path = try std.fs.path.join(a, &.{ lib.dir, "manifest.json" });
    const text = Io.Dir.cwd().readFileAlloc(io, path, a, .limited(4 << 20)) catch {
        diag.* = try std.fmt.allocPrint(a, "cannot read {s}", .{path});
        return error.NoLibrary;
    };
    const root = std.json.parseFromSliceLeaky(Value, a, text, .{}) catch {
        diag.* = try std.fmt.allocPrint(a, "{s} is not JSON", .{path});
        return error.BadManifest;
    };
    try parseInto(&lib, a, root, diag);
    return lib;
}

/// Parse a manifest held in `text` (the unit tests' way in).
pub fn parse(gpa: Allocator, dir: []const u8, text: []const u8, diag: *[]const u8) LoadError!Library {
    var lib = Library{ .arena = .init(gpa), .dir = "", .families = &.{}, .models = &.{} };
    errdefer lib.deinit();
    const a = lib.arena.allocator();
    lib.dir = try a.dupe(u8, dir);
    const root = std.json.parseFromSliceLeaky(Value, a, try a.dupe(u8, text), .{}) catch return error.BadManifest;
    try parseInto(&lib, a, root, diag);
    return lib;
}

fn parseInto(lib: *Library, a: Allocator, root: Value, diag: *[]const u8) LoadError!void {
    if (root != .object) return error.BadManifest;
    const sch = str(root.object.get("schema")) orelse "";
    if (!std.mem.startsWith(u8, sch, "ladybug.model-library/")) {
        diag.* = try std.fmt.allocPrint(a, "not a model library manifest (schema '{s}')", .{sch});
        return error.BadManifest;
    }
    var fams: std.ArrayList(Family) = .empty;
    if (root.object.get("families")) |fv| if (fv == .object) {
        var it = fv.object.iterator();
        while (it.next()) |kv| {
            const f = kv.value_ptr.*;
            if (f != .object) continue;
            try fams.append(a, .{
                .id = kv.key_ptr.*,
                .match = try strings(a, f.object.get("match")),
                .description = str(f.object.get("description")) orelse "",
                .memory = f.object.get("memory"),
                .note = str(f.object.get("note")),
                .machine = f.object.get("machine"),
            });
        }
    };
    var models: std.ArrayList(Model) = .empty;
    const ms = root.object.get("models") orelse return error.BadManifest;
    if (ms != .array) return error.BadManifest;
    for (ms.array.items, 0..) |mv, i| {
        if (mv != .object) return error.BadManifest;
        const o = mv.object;
        const id = str(o.get("id")) orelse {
            diag.* = try std.fmt.allocPrint(a, "models[{d}] has no id", .{i});
            return error.BadManifest;
        };
        var insts: std.ArrayList(Instance) = .empty;
        if (o.get("instances")) |iv| if (iv == .array) for (iv.array.items) |inv| {
            if (inv != .object) continue;
            const b = hex(inv.object.get("base")) orelse {
                diag.* = try std.fmt.allocPrint(a, "{s}: an instance without a base", .{id});
                return error.BadManifest;
            };
            try insts.append(a, .{
                .name = str(inv.object.get("name")),
                .base = b,
                .irq = if (hex(inv.object.get("irq"))) |n| @intCast(n) else null,
                .irqs = inv.object.get("irqs"),
                .families = try strings(a, inv.object.get("families")),
                .args = inv.object.get("args"),
            });
        };
        const plugin_rel = str(o.get("plugin"));
        const plugin: ?[]const u8 = if (plugin_rel) |p| (if (std.mem.eql(u8, p, "builtin")) p else try std.fs.path.resolve(a, &.{ lib.dir, p })) else null;
        if (plugin == null and o.get("machine") == null) {
            diag.* = try std.fmt.allocPrint(a, "{s}: neither a plugin nor machine keys", .{id});
            return error.BadManifest;
        }
        try models.append(a, .{
            .id = id,
            .families = try strings(a, o.get("families")),
            .svd = try strings(a, o.get("svd")),
            .plugin = plugin,
            .model = str(o.get("model")),
            .args = o.get("args"),
            .machine = o.get("machine"),
            .size = hex(o.get("size")) orelse 0x1000,
            .instances = insts.items,
            .covers = str(o.get("covers")) orelse "",
            .leaves_out = str(o.get("leaves_out")) orelse "",
            .rom_writes = if (o.get("rom_writes")) |v| v == .bool and v.bool else false,
            .net = if (o.get("net")) |v| v == .bool and v.bool else false,
            .idle_cost = str(o.get("idle_cost")),
        });
    }
    lib.families = fams.items;
    lib.models = models.items;
}

fn str(v: ?Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn hex(v: ?Value) ?u64 {
    const x = v orelse return null;
    return switch (x) {
        .integer => |i| if (i >= 0) @intCast(i) else null,
        .string => |s| if (std.mem.startsWith(u8, s, "0x")) std.fmt.parseInt(u64, s[2..], 16) catch null else std.fmt.parseInt(u64, s, 10) catch null,
        else => null,
    };
}

fn strings(a: Allocator, v: ?Value) ![]const []const u8 {
    const x = v orelse return &.{};
    if (x != .array) return &.{};
    var out: std.ArrayList([]const u8) = .empty;
    for (x.array.items) |e| if (e == .string) try out.append(a, e.string);
    return out.items;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const test_manifest =
    \\{ "schema": "ladybug.model-library/1",
    \\  "families": { "stm32f4": { "match": ["stm32f4"] }, "stm32g4": { "match": ["stm32g4"] },
    \\                "stm32f1": { "match": ["stm32f1"] } },
    \\  "models": [
    \\    { "id": "f4.rcc", "families": ["stm32f4"], "svd": ["RCC"], "plugin": "stm32.lua", "model": "rcc",
    \\      "args": { "family": "f4" }, "size": "0x400", "instances": [{ "name": "RCC", "base": "0x40023800" }] },
    \\    { "id": "f4.flash", "families": ["stm32f4"], "svd": ["FLASH"], "plugin": "stm32.lua", "model": "flash",
    \\      "size": "0x400", "instances": [{ "name": "FLASH", "base": "0x40023c00" }] },
    \\    { "id": "g4.rcc", "families": ["stm32g4"], "svd": ["RCC"], "plugin": "stm32.lua", "model": "rcc",
    \\      "args": { "family": "g4" }, "size": "0x400", "instances": [{ "name": "RCC", "base": "0x40021000" }] },
    \\    { "id": "f1.rcc", "families": ["stm32f1"], "svd": ["RCC"], "plugin": "stm32.lua", "model": "rcc",
    \\      "size": "0x400", "instances": [{ "name": "RCC", "base": "0x40021000" }] },
    \\    { "id": "usart", "families": ["stm32f4", "stm32g4"], "svd": ["USART*", "UART*"], "plugin": "stm32.lua", "model": "usart",
    \\      "args": { "layout": "v1", "rx": "console" }, "size": "0x400",
    \\      "instances": [{ "name": "USART2", "base": "0x40004400", "irq": 38, "args": { "rx": "none" } }] }
    \\  ] }
;

test "the image's family, from its strings or the SVD's device name" {
    var diag: []const u8 = "";
    var lib = try parse(testing.allocator, "/lib", test_manifest, &diag);
    defer lib.deinit();
    try testing.expectEqualStrings("stm32f4", lib.familyOfDevice("STM32F429x").?);
    try testing.expect(lib.familyOfDevice("nRF51") == null);
    const f = lib.familyOfImage("..stm32f4xx_hal_rcc.c..STM32F4xx..stm32g4 once..").?;
    try testing.expectEqualStrings("stm32f4", f.id);
    try testing.expectEqual(2, f.count);
    try testing.expectEqualStrings("/lib/stm32.lua", lib.models[0].plugin.?);
}

test "a window matches by SVD name, by address in the family, or not at all" {
    var diag: []const u8 = "";
    var lib = try parse(testing.allocator, "/lib", test_manifest, &diag);
    defer lib.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var amb = false;
    // An F4 page with RCC and FLASH in it: both, each at its own base.
    const page = try lib.match(a, "stm32f4", null, 0x4002_3000, 0x1000, &amb);
    try testing.expectEqual(2, page.len);
    try testing.expectEqual(0x4002_3800, page[0].base);
    try testing.expectEqualStrings("f4.flash", page[1].model.id);
    // By SVD name, with the instance's args over the model's and its irq.
    const u = try lib.match(a, "stm32g4", "USART2", 0x4000_4400, 0x400, &amb);
    try testing.expectEqual(1, u.len);
    try testing.expectEqual(38, u[0].irq.?);
    try testing.expectEqualStrings("none", u[0].args.?.object.get("rx").?.string);
    try testing.expectEqualStrings("v1", u[0].args.?.object.get("layout").?.string);
    // 0x40021000 is the G4's RCC and the F1's: without a family, neither
    // (and nothing else either: an address alone is no evidence).
    const g = try lib.match(a, null, null, 0x4002_1000, 0x1000, &amb);
    try testing.expectEqual(0, g.len);
    try testing.expect(amb);
    try testing.expectEqualStrings("g4.rcc", (try lib.match(a, "stm32g4", null, 0x4002_1000, 0x1000, &amb))[0].model.id);
    try testing.expectEqualStrings("f1.rcc", (try lib.match(a, "stm32f1", null, 0x4002_1000, 0x1000, &amb))[0].model.id);
    try testing.expectEqual(0, (try lib.match(a, null, null, 0x4002_3000, 0x1000, &amb)).len);
    // Nothing of the family there.
    try testing.expectEqual(0, (try lib.match(a, "stm32f4", null, 0x5000_0000, 0x1000, &amb)).len);
    try testing.expect(!amb);
    try testing.expect(globMatch("USART*", "usart6") and !globMatch("UART*", "USART1") and globMatch("TIM?", "TIM2"));
}

test "the shipped manifest parses, and every plugin it names exists" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = load(testing.allocator, testing.io, dir, &diag) catch |e| {
        std.debug.print("manifest: {s}\n", .{diag});
        return e;
    };
    defer lib.deinit();
    try testing.expect(lib.models.len >= 30);
    for (lib.models) |m| {
        for (m.families) |f| if (lib.family(f) == null) {
            std.debug.print("{s}: unknown family {s}\n", .{ m.id, f });
            return error.TestUnexpectedResult;
        };
        if (m.plugin) |p| if (!std.mem.eql(u8, p, "builtin")) {
            Io.Dir.cwd().access(testing.io, p, .{}) catch {
                std.debug.print("{s}: no plugin {s}\n", .{ m.id, p });
                return error.TestUnexpectedResult;
            };
        };
    }
}

test "the shipped manifest knows the STM32H7: its SVD's device, its D3 page, its DMA and USARTs (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    // cmsis-svd-data's STM32H743x.svd names its device so; a HAL build's
    // asserts name stm32h7xx_hal_rcc.c.
    try testing.expectEqualStrings("stm32h7", lib.familyOfDevice("STM32H743x").?);
    try testing.expectEqualStrings("stm32h7", lib.familyOfImage("..stm32h7xx_hal_rcc.c..").?.id);
    try testing.expect(lib.family("stm32h7").?.memory != null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // No SVD: RCC and PWR share a 4 KiB page of D3's AHB4, at their own bases.
    const page = try lib.match(aa, "stm32h7", null, 0x5802_4000, 0x1000, &amb);
    try testing.expectEqual(2, page.len);
    try testing.expectEqualStrings("stm32h7.rcc", page[0].model.id);
    try testing.expectEqual(0x5802_4400, page[0].base);
    try testing.expectEqualStrings("stm32h7.pwr", page[1].model.id);
    // The F4's RCC address is nothing on the H7 (its D2 AHB1 has the DMAs at 0x40020000).
    for (try lib.match(aa, "stm32h7", null, 0x4002_3000, 0x1000, &amb)) |m| try testing.expect(!std.mem.eql(u8, m.model.id, "stm32f4.rcc"));
    // By SVD name: the H7's FLASH is "Flash"; DMA1 has a line per stream.
    try testing.expectEqualStrings("stm32h7.flash", (try lib.match(aa, "stm32h7", "Flash", 0x5200_2000, 0x1000, &amb))[0].model.id);
    const d = try lib.match(aa, "stm32h7", "DMA1", 0x4002_0000, 0x400, &amb);
    try testing.expectEqualStrings("stm32h7.dma", d[0].model.id);
    try testing.expectEqual(8, d[0].irqs.?.array.items.len);
    // USART1 at the H7's base with its DMAMUX1 request ids; the G4's
    // USART2 keeps no DMA arguments.
    const u = try lib.match(aa, "stm32h7", "USART1", 0x4001_1000, 0x400, &amb);
    try testing.expectEqualStrings("stm32.usart_v2", u[0].model.id);
    try testing.expectEqual(@as(i64, 41), u[0].args.?.object.get("dma_rx").?.integer);
    const g = try lib.match(aa, "stm32g4", "USART2", 0x4000_4400, 0x400, &amb);
    try testing.expect(g[0].args.?.object.get("dma_rx") == null);
}

test "the shipped manifest gives an nRF52 the same models by SVD name as by address; an nRF51's ECB the stub (M33 FT-12 proofreading 2.1)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // What a Bluetooth controller needs (nrf52840.svd's names): an entry
    // of both families that also names one must not come first.
    const want = [_]struct { name: []const u8, base: u64, id: []const u8, model: []const u8 }{
        .{ .name = "ECB", .base = 0x4000_e000, .id = "nrf52.ecb", .model = "ecb" },
        .{ .name = "RADIO", .base = 0x4000_1000, .id = "nrf52.radio", .model = "radio" },
        .{ .name = "TIMER0", .base = 0x4000_8000, .id = "nrf52.timer", .model = "timer_exact" },
        .{ .name = "RTC0", .base = 0x4000_b000, .id = "nrf52.rtc", .model = "rtc_exact" },
        .{ .name = "RNG", .base = 0x4000_d000, .id = "nrf52.rng", .model = "rng" },
    };
    for (want) |w| {
        const by_name = try lib.match(aa, "nrf52", w.name, w.base, 0x1000, &amb);
        const by_addr = try lib.match(aa, "nrf52", null, w.base, 0x1000, &amb);
        try testing.expectEqual(1, by_name.len);
        try testing.expectEqual(1, by_addr.len);
        try testing.expectEqualStrings(w.id, by_name[0].model.id);
        try testing.expectEqualStrings(w.id, by_addr[0].model.id);
        try testing.expectEqualStrings(w.model, by_name[0].model.model.?);
        try testing.expectEqualStrings("svd", by_name[0].by);
    }
    try testing.expectEqualStrings("nrf51.ecb", (try lib.match(aa, "nrf51", "ECB", 0x4000_e000, 0x1000, &amb))[0].model.id);
    try testing.expectEqualStrings("nrf51.ecb", (try lib.match(aa, "nrf51", null, 0x4000_e000, 0x1000, &amb))[0].model.id);
    try testing.expectEqualStrings("nrf.event_only", (try lib.match(aa, "nrf52", "TEMP", 0x4000_c000, 0x1000, &amb))[0].model.id);
}

test "the shipped manifest knows the STM32F0: its SVD's device, its RCC page, its channel DMA and USARTs (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    // cmsis-svd-data's STM32F072x.svd; a HAL build's stm32f0xx_hal_rcc.c.
    try testing.expectEqualStrings("stm32f0", lib.familyOfDevice("STM32F072x").?);
    try testing.expectEqualStrings("stm32f0", lib.familyOfImage("..stm32f0xx_hal_rcc.c..").?.id);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // No SVD: the RCC's page has the F0's RCC (the F1's and G4's address too).
    const page = try lib.match(aa, "stm32f0", null, 0x4002_1000, 0x1000, &amb);
    try testing.expectEqual(1, page.len);
    try testing.expectEqualStrings("stm32f0.rcc", page[0].model.id);
    try testing.expectEqualStrings("f0", page[0].args.?.object.get("family").?.string);
    // The SVD's "DMA": the channel DMA with the NVIC's three lines.
    const d = try lib.match(aa, "stm32f0", "DMA", 0x4002_0000, 0x400, &amb);
    try testing.expectEqualStrings("stm32f0.dma", d[0].model.id);
    try testing.expectEqualStrings("dma_ch", d[0].model.model.?);
    try testing.expectEqual(3, d[0].irqs.?.array.items.len);
    // USART2 at the F0's interrupt with its request names; TIM6 at 17.
    const u = try lib.match(aa, "stm32f0", "USART2", 0x4000_4400, 0x400, &amb);
    try testing.expectEqual(28, u[0].irq.?);
    try testing.expectEqualStrings("usart2_tx", u[0].args.?.object.get("dma_tx").?.string);
    try testing.expectEqual(17, (try lib.match(aa, "stm32f0", "TIM6", 0x4000_1000, 0x400, &amb))[0].irq.?);
    // The G4's USART2 is as it was.
    try testing.expectEqual(38, (try lib.match(aa, "stm32g4", "USART2", 0x4000_4400, 0x400, &amb))[0].irq.?);
}

test "the shipped manifest knows the STM32L0: its SVD's LPUSART1, the IOPORT's GPIO, CSELR's requests (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    try testing.expectEqualStrings("stm32l0", lib.familyOfDevice("STM32L0x3").?);
    try testing.expectEqualStrings("stm32l0", lib.familyOfImage("..stm32l0xx_hal_rcc.c..").?.id);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // cmsis-svd-data names the LPUART "LPUSART1": the USART model at the
    // L07x's interrupt (the SVD's own interrupt numbers are not the part's).
    const u = try lib.match(aa, "stm32l0", "LPUSART1", 0x4000_4800, 0x400, &amb);
    try testing.expectEqualStrings("stm32l0.usart", u[0].model.id);
    try testing.expectEqual(29, u[0].irq.?);
    try testing.expectEqualStrings("lpuart1_tx", u[0].args.?.object.get("dma_tx").?.string);
    // No SVD: GPIOA on the IOPORT bus, its reset MODER.
    const g = try lib.match(aa, "stm32l0", null, 0x5000_0000, 0x1000, &amb);
    try testing.expectEqualStrings("stm32l0.gpio", g[0].model.id);
    try testing.expectEqualStrings("0xebfffcff", g[0].args.?.object.get("moder").?.string);
    const d = try lib.match(aa, "stm32l0", "DMA1", 0x4002_0000, 0x400, &amb);
    try testing.expectEqualStrings("dma_ch", d[0].model.model.?);
    try testing.expect(d[0].args.?.object.get("csel") != null);
    try testing.expectEqualStrings("l0", (try lib.match(aa, "stm32l0", "Flash", 0x4002_2000, 0x400, &amb))[0].args.?.object.get("family").?.string);
}

test "the shipped manifest knows the STM32WB: ST's SVD names, not the WB0x or WBA, its DMA through DMAMUX1 (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    // ST's STM32WB55_CM4.svd; a HAL build's stm32wbxx_hal_rcc.c.
    try testing.expectEqualStrings("stm32wb", lib.familyOfDevice("STM32WB55_CM4").?);
    try testing.expectEqualStrings("stm32wb", lib.familyOfDevice("STM32WB35_CM4").?);
    try testing.expectEqualStrings("stm32wb", lib.familyOfImage("..stm32wbxx_hal_rcc.c..").?.id);
    // The STM32WB0x (Cortex-M0+) and the STM32WBA (Cortex-M33) are other
    // parts with other register maps: no family here.
    try testing.expect(lib.familyOfDevice("STM32WB09") == null);
    try testing.expect(lib.familyOfDevice("STM32WBA52") == null);
    try testing.expect(lib.familyOfImage("..stm32wbaxx_hal_rcc.c..stm32wb0x_hal_rcc.c..") == null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // No SVD: the RCC's page has RCC, PWR and EXTI (0x58000000-0x58000bff).
    const page = try lib.match(aa, "stm32wb", null, 0x5800_0000, 0x1000, &amb);
    try testing.expectEqual(3, page.len);
    try testing.expectEqualStrings("stm32wb.rcc", page[0].model.id);
    try testing.expectEqualStrings("wb", page[0].args.?.object.get("family").?.string);
    // The SVD's names: "Flash" (the L4's layout, the WB's ACR reset),
    // "SYSCFG_VREFBUF".
    const f = try lib.match(aa, "stm32wb", "Flash", 0x5800_4000, 0x400, &amb);
    try testing.expectEqualStrings("l4", f[0].args.?.object.get("family").?.string);
    try testing.expectEqualStrings("0x600", f[0].args.?.object.get("acr").?.string);
    try testing.expectEqualStrings("stm32wb.storage", (try lib.match(aa, "stm32wb", "SYSCFG_VREFBUF", 0x4001_0000, 0x400, &amb))[0].model.id);
    // DMA2: the channel DMA from DMAMUX1's channel 7 on, a line a channel.
    const d = try lib.match(aa, "stm32wb", "DMA2", 0x4002_0400, 0x400, &amb);
    try testing.expectEqualStrings("dma_ch", d[0].model.model.?);
    try testing.expectEqual(7, d[0].args.?.object.get("mux").?.integer);
    try testing.expectEqual(7, d[0].irqs.?.array.items.len);
    // USART1 at the WB's interrupt with its DMAMUX request ids; TIM17
    // (no interrupt in the SVD) on TIM1_TRG_COM_TIM17.
    const u = try lib.match(aa, "stm32wb", "USART1", 0x4001_3800, 0x400, &amb);
    try testing.expectEqual(36, u[0].irq.?);
    try testing.expectEqual(15, u[0].args.?.object.get("dma_tx").?.integer);
    try testing.expectEqual(26, (try lib.match(aa, "stm32wb", "TIM17", 0x4001_4800, 0x400, &amb))[0].irq.?);
    // The L4's USART1 is as it was.
    try testing.expectEqual(37, (try lib.match(aa, "stm32l4", "USART1", 0x4001_3800, 0x400, &amb))[0].irq.?);
}
test "the shipped manifest knows the STM32U5: its SVD's device, the non-secure bases, its map, ICACHE (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    // cmsis-svd-data's STM32U575.svd; a HAL build's stm32u5xx_hal_rcc.c.
    try testing.expectEqualStrings("stm32u5", lib.familyOfDevice("STM32U575").?);
    try testing.expectEqualStrings("stm32u5", lib.familyOfImage("..stm32u5xx_hal_rcc.c..").?.id);
    // Its own memory map: no ITCM, SRAM4 in the smart run domain.
    const fam = lib.family("stm32u5").?;
    try testing.expect(fam.memory != null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // No SVD: PWR and RCC share the page at 0x46020000 + 0x800.
    const page = try lib.match(aa, "stm32u5", null, 0x4602_0000, 0x1000, &amb);
    try testing.expectEqual(2, page.len);
    var seen_rcc = false;
    for (page) |m| {
        if (std.mem.eql(u8, m.model.id, "stm32u5.rcc")) {
            seen_rcc = true;
            try testing.expectEqualStrings("u5", m.args.?.object.get("family").?.string);
        } else try testing.expectEqualStrings("stm32u5.pwr", m.model.id);
    }
    try testing.expect(seen_rcc);
    // GPIOA at its non-secure alias with the debug pins' reset MODER; the
    // SVD's "ICache"; LPUART1 and I2C3 in the APB3 domain.
    const g = try lib.match(aa, "stm32u5", null, 0x4202_0000, 0x400, &amb);
    try testing.expectEqualStrings("stm32u5.gpio", g[0].model.id);
    try testing.expectEqualStrings("0xabffffff", g[0].args.?.object.get("moder").?.string);
    try testing.expectEqualStrings("stm32u5.icache", (try lib.match(aa, "stm32u5", "ICache", 0x4003_0400, 0x400, &amb))[0].model.id);
    const u = try lib.match(aa, "stm32u5", "LPUART1", 0x4600_2400, 0x400, &amb);
    try testing.expectEqualStrings("stm32u5.usart", u[0].model.id);
    try testing.expectEqual(66, u[0].irq.?);
    try testing.expectEqual(88, (try lib.match(aa, "stm32u5", "I2C3", 0x4600_2800, 0x400, &amb))[0].irq.?);
    try testing.expectEqual(50, (try lib.match(aa, "stm32u5", "TIM7", 0x4000_1400, 0x400, &amb))[0].irq.?);
    try testing.expectEqualStrings("u5", (try lib.match(aa, "stm32u5", "FLASH", 0x4002_2000, 0x400, &amb))[0].args.?.object.get("family").?.string);
    // The U5's SPI is the H7's generation: no model claims it.
    try testing.expectEqual(0, (try lib.match(aa, "stm32u5", "SPI1", 0x4001_3000, 0x400, &amb)).len);
}
test "the GD32F10x family, the ADC and bxCAN where the parts have them (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    // GigaDevice's names (RCU, FMC, PMU; USART0, TIMER1, CAN0, ADC0: from 0)
    // on the STM32F1's models, at the STM32F1's bases and interrupts.
    try testing.expectEqualStrings("gd32f1", lib.familyOfDevice("GD32F103xx").?);
    try testing.expectEqualStrings("gd32f1", lib.familyOfImage("..\x00GD32F10x USART0: CK_SYS %lu\x00..").?.id);
    try testing.expectEqualStrings("gd32f1.rcu", (try lib.match(aa, "gd32f1", "RCU", 0x4002_1000, 0x400, &amb))[0].model.id);
    try testing.expectEqualStrings("gd32f1.fmc", (try lib.match(aa, "gd32f1", "FMC", 0x4002_2000, 0x400, &amb))[0].model.id);
    try testing.expectEqualStrings("gd32f1.pmu", (try lib.match(aa, "gd32f1", "PMU", 0x4000_7000, 0x400, &amb))[0].model.id);
    const us0 = try lib.match(aa, "gd32f1", "USART0", 0x4001_3800, 0x400, &amb);
    try testing.expectEqualStrings("gd32f1.usart", us0[0].model.id);
    try testing.expectEqual(37, us0[0].irq.?);
    try testing.expectEqual(38, (try lib.match(aa, "gd32f1", "USART1", 0x4000_4400, 0x400, &amb))[0].irq.?);
    try testing.expectEqual(28, (try lib.match(aa, "gd32f1", "TIMER1", 0x4000_0000, 0x400, &amb))[0].irq.?);
    try testing.expectEqualStrings("gd32f1.can", (try lib.match(aa, "gd32f1", "CAN0", 0x4000_6400, 0x400, &amb))[0].model.id);
    const a0 = try lib.match(aa, "gd32f1", "ADC0", 0x4001_2400, 0x400, &amb);
    try testing.expectEqualStrings("gd32f1.adc", a0[0].model.id);
    try testing.expectEqual(18, a0[0].irq.?);
    // The STM32 ADCs: the F1's a page each, the F2/F4's three in one.
    try testing.expectEqualStrings("stm32.adc_f1", (try lib.match(aa, "stm32f1", "ADC1", 0x4001_2400, 0x400, &amb))[0].model.id);
    try testing.expectEqualStrings("stm32.adc_f4", (try lib.match(aa, "stm32f4", "ADC1", 0x4001_2000, 0x400, &amb))[0].model.id);
    try testing.expectEqualStrings("stm32.adc_f4", (try lib.match(aa, "stm32f2", null, 0x4001_2000, 0x400, &amb))[0].model.id);
    // TIM5 / TIMER4 on the F1s too (high-density parts; interrupt 50).
    try testing.expectEqual(50, (try lib.match(aa, "stm32f1", "TIM5", 0x4000_0c00, 0x400, &amb))[0].irq.?);
    const t4 = try lib.match(aa, "gd32f1", "TIMER4", 0x4000_0c00, 0x400, &amb);
    try testing.expectEqualStrings("gd32f1.timer", t4[0].model.id);
    try testing.expectEqual(50, t4[0].irq.?);
    // The F1's ADC1 raises DMA1's channel 1 request; ADC3 none here.
    const a1 = try lib.match(aa, "stm32f1", "ADC1", 0x4001_2400, 0x400, &amb);
    try testing.expectEqualStrings("adc1", a1[0].args.?.object.get("dma").?.string);
    try testing.expectEqualStrings("f1", a1[0].args.?.object.get("layout").?.string);
    try testing.expect((try lib.match(aa, "stm32f1", "ADC3", 0x4001_3c00, 0x400, &amb))[0].args.?.object.get("dma") == null);
    try testing.expectEqualStrings("adc0", a0[0].args.?.object.get("dma").?.string);
    const d1 = try lib.match(aa, "stm32f1", "DMA1", 0x4002_0000, 0x400, &amb);
    try testing.expectEqualStrings("stm32f1.dma", d1[0].model.id);
    try testing.expectEqual(7, d1[0].irqs.?.array.items.len);
    try testing.expectEqual(11, d1[0].irqs.?.array.items[0].integer);
    try testing.expectEqualStrings("gd32f1.dma", (try lib.match(aa, "gd32f1", "DMA0", 0x4002_0000, 0x400, &amb))[0].model.id);
    // bxCAN: the F7's and the L4's CAN1, as the F4's (28 banks) and the
    // F1's (14).
    for ([_][]const u8{ "stm32f1", "stm32f2", "stm32f4", "stm32f7", "stm32l4" }) |f| {
        const c = try lib.match(aa, f, "CAN1", 0x4000_6400, 0x400, &amb);
        try testing.expectEqualStrings("stm32.bxcan", c[0].model.id);
        try testing.expectEqual(4, c[0].irqs.?.array.items.len);
        try testing.expectEqual(19, c[0].irqs.?.array.items[0].integer);
    }
    // No bxCAN on the parts with FDCAN or none.
    for ([_][]const u8{ "stm32g4", "stm32h7", "stm32wb", "stm32u5", "stm32l0" }) |f|
        try testing.expectEqual(0, (try lib.match(aa, f, null, 0x4000_6400, 0x400, &amb)).len);
}

test "the shipped manifest knows the Kinetis K64F: NXP's SVD device, RIOT's board string, its map, the PIT's four lines (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    try testing.expectEqualStrings("k64f", lib.familyOfDevice("MK64F12").?);
    try testing.expectEqualStrings("k64f", lib.familyOfImage("..a(n) %s board.\x00frdm-k64f\x00kinetis\x00..").?.id);
    try testing.expect(lib.family("k64f").?.memory != null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    const u = try lib.match(aa, "k64f", "UART0", 0x4006_a000, 0x1000, &amb);
    try testing.expectEqualStrings("k64f.uart", u[0].model.id);
    try testing.expect(std.mem.endsWith(u8, u[0].model.plugin.?, "kinetis.lua"));
    try testing.expectEqual(31, u[0].irq.?);
    try testing.expectEqual(66, (try lib.match(aa, "k64f", "UART4", 0x400e_a000, 0x1000, &amb))[0].irq.?);
    try testing.expectEqualStrings("k64f.mcg", (try lib.match(aa, "k64f", null, 0x4006_4000, 0x1000, &amb))[0].model.id);
    // SIM is two pages: SOPT1 in the first, the clock gates in the second.
    try testing.expectEqualStrings("k64f.sim", (try lib.match(aa, "k64f", null, 0x4004_8000, 0x1000, &amb))[0].model.id);
    try testing.expectEqualStrings("k64f.gpio", (try lib.match(aa, "k64f", "GPIOB", 0x400f_f040, 0x40, &amb))[0].model.id);
    const pit = try lib.match(aa, "k64f", "PIT", 0x4003_7000, 0x1000, &amb);
    try testing.expectEqualStrings("k64f.pit", pit[0].model.id);
    try testing.expectEqual(4, pit[0].irqs.?.array.items.len);
    try testing.expectEqual(51, pit[0].irqs.?.array.items[3].integer);
    // No model for the LPTMR, the FTMs or the ADC.
    try testing.expectEqual(0, (try lib.match(aa, "k64f", "LPTMR0", 0x4004_0000, 0x1000, &amb)).len);
    try testing.expectEqual(0, (try lib.match(aa, "k64f", "ADC0", 0x4003_b000, 0x1000, &amb)).len);
}
test "the shipped manifest knows the SAM3X: Atmel's SVD device, RIOT's board string, its map, UART and USARTs, the TC's lines (M33 FT-7)" {
    var diag: []const u8 = "";
    const dir = try std.fs.path.join(testing.allocator, &.{ build_options.src_root, "plugins", "lib" });
    defer testing.allocator.free(dir);
    var lib = try load(testing.allocator, testing.io, dir, &diag);
    defer lib.deinit();
    try testing.expectEqualStrings("sam3x", lib.familyOfDevice("ATSAM3X8E").?);
    try testing.expectEqualStrings("sam3x", lib.familyOfImage("..a(n) %s board.\x00arduino-due\x00sam3\x00..").?.id);
    try testing.expect(lib.family("sam3x").?.memory != null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var amb = false;
    const u = try lib.match(aa, "sam3x", "UART", 0x400e_0800, 0x140, &amb);
    try testing.expectEqualStrings("sam3x.uart", u[0].model.id);
    try testing.expectEqual(8, u[0].irq.?);
    const us = try lib.match(aa, "sam3x", "USART1", 0x4009_c000, 0x4000, &amb);
    try testing.expectEqualStrings("sam3x.uart", us[0].model.id);
    try testing.expectEqual(18, us[0].irq.?);
    try testing.expectEqualStrings("sam3x.pmc", (try lib.match(aa, "sam3x", null, 0x400e_0600, 0x200, &amb))[0].model.id);
    try testing.expectEqualStrings("sam3x.pio", (try lib.match(aa, "sam3x", "PIOD", 0x400e_1400, 0x200, &amb))[0].model.id);
    // CHIPID sits between the UART and EFC0, a model of its own size.
    try testing.expectEqualStrings("sam3x.chipid", (try lib.match(aa, "sam3x", "CHIPID", 0x400e_0940, 0xc0, &amb))[0].model.id);
    const t = try lib.match(aa, "sam3x", "TC1", 0x4008_4000, 0x4000, &amb);
    try testing.expectEqualStrings("sam3x.tc", t[0].model.id);
    try testing.expectEqual(3, t[0].irqs.?.array.items.len);
    try testing.expectEqual(30, t[0].irqs.?.array.items[0].integer);
    // No model for SPI, TWI or the PWM.
    try testing.expectEqual(0, (try lib.match(aa, "sam3x", "SPI0", 0x4000_8000, 0x4000, &amb)).len);
    try testing.expectEqual(0, (try lib.match(aa, "sam3x", "PWM", 0x4009_4000, 0x4000, &amb)).len);
}
test "an instance's several interrupt lines, a family's note and machine keys (M31 RE-3, M32 RE-6)" {
    var diag: []const u8 = "";
    var lib = try parse(testing.allocator, "/lib",
        \\{ "schema": "ladybug.model-library/1",
        \\  "families": { "rp2040": { "match": ["rp2040"], "note": "give the boot ROM a file", "machine": { "cpus": 2 },
        \\                            "memory": [ { "name": "flash", "kind": "rom", "base": "0x10000000", "size": "2M" } ] } },
        \\  "models": [
        \\    { "id": "rp2040.timer", "families": ["rp2040"], "svd": ["TIMER"], "plugin": "rp2040.lua", "model": "timer",
        \\      "size": "0x4000", "instances": [{ "name": "TIMER", "base": "0x40054000", "irqs": [0, 1, 2, 3] }] } ] }
    , &diag);
    defer lib.deinit();
    try testing.expectEqualStrings("give the boot ROM a file", lib.family("rp2040").?.note.?);
    try testing.expectEqual(@as(i64, 2), lib.family("rp2040").?.machine.?.object.get("cpus").?.integer);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var amb = false;
    const m = try lib.match(arena.allocator(), "rp2040", "TIMER", 0x4005_4000, 0x1000, &amb);
    try testing.expectEqual(1, m.len);
    try testing.expectEqual(4, m[0].irqs.?.array.items.len);
    try testing.expectEqual(0x4000, m[0].size);
}
