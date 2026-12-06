//! Whole-machine snapshots: registers plus all of guest RAM, in one file.
//!
//! The point is being able to park a guest at an interesting moment -- just
//! after a decryption stub has unpacked itself, say -- and come back to exactly
//! that state as many times as you like. It is also the foundation for
//! snapshot-and-restore fuzzing: take one snapshot, then restore, mutate an
//! input and run, over and over.
//!
//! The format is written field by field rather than by dumping structs, so a
//! file stays readable across kernels whose `kvm_sregs` happens to differ, and
//! across a ladybug built for a different target.

const std = @import("std");
const Allocator = std.mem.Allocator;

const abi = @import("../kvm.zig").abi;
const GuestMemory = @import("mem.zig").GuestMemory;

pub const MAGIC = "LDYBSNP\x00";
/// 2 added the MSRs and the guest's debug registers (PLAN.md M14, X86-5);
/// 3 the FPU state (`kvm_fpu`, X86-4). Versions 1 and 2 still read, with
/// none of what came later (an FPU as reset leaves it).
pub const VERSION: u32 = 3;

pub const Error = error{
    /// The file does not start with the ladybug snapshot magic.
    BadMagic,
    /// A version this build does not write.
    VersionMismatch,
    /// The file ends in the middle of something.
    Truncated,
    /// A field holds a value no snapshot could have: a CPU width other than
    /// 16, 32 or 64.
    BadField,
    /// A region is not where this machine has RAM, or does not fit. Checked
    /// for every region before any is written, so a bad file leaves memory
    /// untouched.
    DoesNotFit,
};

/// A captured machine state.
pub const Snapshot = struct {
    cpu_bits: u32,
    regs: abi.kvm_regs,
    sregs: abi.kvm_sregs,
    /// The MSRs `kvm_sregs` does not hold (`msr_list`), owned.
    msrs: []abi.kvm_msr_entry = &.{},
    /// DR0-DR3, DR6, DR7.
    debugregs: [6]u64 = .{ 0, 0, 0, 0, 0xffff_0ff0, 0x400 },
    /// The x87, MXCSR and XMM registers; null in a file older than 3.
    fpu: ?abi.kvm_fpu = null,
    /// `(guest physical address, contents)` for every RAM region.
    regions: []Region,
    gpa: Allocator,

    pub const Region = struct {
        addr: u64,
        bytes: []u8,
    };

    pub fn deinit(self: *Snapshot) void {
        for (self.regions) |r| self.gpa.free(r.bytes);
        self.gpa.free(self.regions);
        self.gpa.free(self.msrs);
        self.* = undefined;
    }

    /// Total bytes of RAM captured.
    pub fn memorySize(self: Snapshot) usize {
        var total: usize = 0;
        for (self.regions) |r| total += r.bytes.len;
        return total;
    }

    /// Copy the snapshot's RAM back into `mem`. All or nothing: every
    /// region is checked against the machine's memory before any is written.
    pub fn restoreMemory(self: Snapshot, mem: *const GuestMemory) !void {
        for (self.regions) |r| {
            if (!mem.isBacked(r.addr, r.bytes.len)) return Error.DoesNotFit;
        }
        for (self.regions) |r| try mem.write(r.addr, r.bytes);
    }

    /// Serialise to the on-disk representation. Caller owns the result.
    pub fn toBytes(self: Snapshot, gpa: Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        var w = Writer{ .list = &out, .gpa = gpa };

        try w.bytes(MAGIC);
        try w.int(u32, VERSION);
        try w.int(u32, self.cpu_bits);

        const r = self.regs;
        for ([_]u64{
            r.rax, r.rbx,    r.rcx, r.rdx, r.rsi, r.rdi, r.rsp, r.rbp,
            r.r8,  r.r9,     r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
            r.rip, r.rflags,
        }) |v| try w.int(u64, v);

        const s = self.sregs;
        for ([_]abi.kvm_segment{ s.cs, s.ds, s.es, s.fs, s.gs, s.ss, s.tr, s.ldt }) |seg| {
            try w.segment(seg);
        }
        try w.dtable(s.gdt);
        try w.dtable(s.idt);
        for ([_]u64{ s.cr0, s.cr2, s.cr3, s.cr4, s.cr8, s.efer, s.apic_base }) |v| {
            try w.int(u64, v);
        }
        for (s.interrupt_bitmap) |v| try w.int(u64, v);

        try w.int(u32, @intCast(self.msrs.len));
        for (self.msrs) |m| {
            try w.int(u32, m.index);
            try w.int(u64, m.data);
        }
        for (self.debugregs) |v| try w.int(u64, v);

        // The FPU: a presence byte, then kvm_fpu field by field.
        try w.int(u8, @intFromBool(self.fpu != null));
        if (self.fpu) |f| {
            for (f.fpr) |x| try w.bytes(&x);
            try w.int(u16, f.fcw);
            try w.int(u16, f.fsw);
            try w.int(u8, f.ftwx);
            try w.int(u16, f.last_opcode);
            try w.int(u64, f.last_ip);
            try w.int(u64, f.last_dp);
            for (f.xmm) |x| try w.bytes(&x);
            try w.int(u32, f.mxcsr);
        }

        try w.int(u32, @intCast(self.regions.len));
        for (self.regions) |region| {
            try w.int(u64, region.addr);
            try w.int(u64, region.bytes.len);
            try w.bytes(region.bytes);
        }
        return out.toOwnedSlice(gpa);
    }

    /// Parse the on-disk representation. The result owns its memory.
    pub fn fromBytes(gpa: Allocator, data: []const u8) !Snapshot {
        var r = Reader{ .data = data };

        if (!std.mem.eql(u8, try r.take(MAGIC.len), MAGIC)) return Error.BadMagic;
        const version = try r.int(u32);
        if (version < 1 or version > VERSION) return Error.VersionMismatch;
        const cpu_bits = try r.int(u32);
        if (cpu_bits != 16 and cpu_bits != 32 and cpu_bits != 64) return Error.BadField;

        var gp: [18]u64 = undefined;
        for (&gp) |*slot| slot.* = try r.int(u64);
        const regs = abi.kvm_regs{
            .rax = gp[0],
            .rbx = gp[1],
            .rcx = gp[2],
            .rdx = gp[3],
            .rsi = gp[4],
            .rdi = gp[5],
            .rsp = gp[6],
            .rbp = gp[7],
            .r8 = gp[8],
            .r9 = gp[9],
            .r10 = gp[10],
            .r11 = gp[11],
            .r12 = gp[12],
            .r13 = gp[13],
            .r14 = gp[14],
            .r15 = gp[15],
            .rip = gp[16],
            .rflags = gp[17],
        };

        var sregs = std.mem.zeroes(abi.kvm_sregs);
        sregs.cs = try r.segment();
        sregs.ds = try r.segment();
        sregs.es = try r.segment();
        sregs.fs = try r.segment();
        sregs.gs = try r.segment();
        sregs.ss = try r.segment();
        sregs.tr = try r.segment();
        sregs.ldt = try r.segment();
        sregs.gdt = try r.dtable();
        sregs.idt = try r.dtable();
        sregs.cr0 = try r.int(u64);
        sregs.cr2 = try r.int(u64);
        sregs.cr3 = try r.int(u64);
        sregs.cr4 = try r.int(u64);
        sregs.cr8 = try r.int(u64);
        sregs.efer = try r.int(u64);
        sregs.apic_base = try r.int(u64);
        for (&sregs.interrupt_bitmap) |*slot| slot.* = try r.int(u64);

        var msrs: std.ArrayList(abi.kvm_msr_entry) = .empty;
        errdefer msrs.deinit(gpa);
        var debugregs: [6]u64 = .{ 0, 0, 0, 0, 0xffff_0ff0, 0x400 };
        if (version >= 2) {
            const n = try r.int(u32);
            // As for the regions: fail on the data, not on the count.
            for (0..n) |_| {
                const index = try r.int(u32);
                try msrs.append(gpa, .{ .index = index, .reserved = 0, .data = try r.int(u64) });
            }
            for (&debugregs) |*d| d.* = try r.int(u64);
        }
        var fpu: ?abi.kvm_fpu = null;
        if (version >= 3 and try r.int(u8) != 0) {
            var f = std.mem.zeroes(abi.kvm_fpu);
            for (&f.fpr) |*x| x.* = (try r.take(16))[0..16].*;
            f.fcw = try r.int(u16);
            f.fsw = try r.int(u16);
            f.ftwx = try r.int(u8);
            f.last_opcode = try r.int(u16);
            f.last_ip = try r.int(u64);
            f.last_dp = try r.int(u64);
            for (&f.xmm) |*x| x.* = (try r.take(16))[0..16].*;
            f.mxcsr = try r.int(u32);
            fpu = f;
        }

        const count = try r.int(u32);
        // Do not reserve for the claimed count: a corrupt file must fail on
        // the data it does not have, not by asking for four billion regions.
        var regions: std.ArrayList(Region) = .empty;
        errdefer {
            for (regions.items) |region| gpa.free(region.bytes);
            regions.deinit(gpa);
        }
        for (0..count) |_| {
            const addr = try r.int(u64);
            const len = std.math.cast(usize, try r.int(u64)) orelse return Error.Truncated;
            const bytes = try gpa.dupe(u8, try r.take(len));
            errdefer gpa.free(bytes);
            try regions.append(gpa, .{ .addr = addr, .bytes = bytes });
        }

        const owned_regions = try regions.toOwnedSlice(gpa);
        errdefer {
            for (owned_regions) |region| gpa.free(region.bytes);
            gpa.free(owned_regions);
        }
        return .{
            .cpu_bits = cpu_bits,
            .regs = regs,
            .sregs = sregs,
            .msrs = try msrs.toOwnedSlice(gpa),
            .debugregs = debugregs,
            .fpu = fpu,
            .regions = owned_regions,
            .gpa = gpa,
        };
    }
};

const Writer = struct {
    list: *std.ArrayList(u8),
    gpa: Allocator,

    fn bytes(self: *Writer, data: []const u8) !void {
        try self.list.appendSlice(self.gpa, data);
    }

    fn int(self: *Writer, comptime T: type, value: T) !void {
        var buf: [@divExact(@typeInfo(T).int.bits, 8)]u8 = undefined;
        std.mem.writeInt(T, &buf, value, .little);
        try self.bytes(&buf);
    }

    fn segment(self: *Writer, seg: abi.kvm_segment) !void {
        try self.int(u64, seg.base);
        try self.int(u32, seg.limit);
        try self.int(u16, seg.selector);
        for ([_]u8{
            seg.type,     seg.present, seg.dpl, seg.db,
            seg.s,        seg.l,       seg.g,   seg.avl,
            seg.unusable,
        }) |b| try self.int(u8, b);
    }

    fn dtable(self: *Writer, d: abi.kvm_dtable) !void {
        try self.int(u64, d.base);
        try self.int(u16, d.limit);
    }
};

const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    fn take(self: *Reader, n: usize) Error![]const u8 {
        const end = std.math.add(usize, self.pos, n) catch return Error.Truncated;
        if (end > self.data.len) return Error.Truncated;
        defer self.pos = end;
        return self.data[self.pos..end];
    }

    fn int(self: *Reader, comptime T: type) Error!T {
        const n = @divExact(@typeInfo(T).int.bits, 8);
        const slice = try self.take(n);
        return std.mem.readInt(T, slice[0..n], .little);
    }

    fn segment(self: *Reader) Error!abi.kvm_segment {
        return .{
            .base = try self.int(u64),
            .limit = try self.int(u32),
            .selector = try self.int(u16),
            .type = try self.int(u8),
            .present = try self.int(u8),
            .dpl = try self.int(u8),
            .db = try self.int(u8),
            .s = try self.int(u8),
            .l = try self.int(u8),
            .g = try self.int(u8),
            .avl = try self.int(u8),
            .unusable = try self.int(u8),
            .padding = 0,
        };
    }

    fn dtable(self: *Reader) Error!abi.kvm_dtable {
        return .{
            .base = try self.int(u64),
            .limit = try self.int(u16),
            .padding = .{ 0, 0, 0 },
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

fn sample(gpa: Allocator) !Snapshot {
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    sregs.cs = .{
        .base = 0,
        .limit = 0xffff_ffff,
        .selector = 0x08,
        .type = 0xb,
        .present = 1,
        .dpl = 0,
        .db = 0,
        .s = 1,
        .l = 1,
        .g = 1,
        .avl = 0,
        .unusable = 0,
        .padding = 0,
    };
    sregs.cr0 = 0x8005_0033;
    sregs.cr3 = 0x9000;
    sregs.efer = 0x500;
    sregs.gdt = .{ .base = 0x500, .limit = 31, .padding = .{ 0, 0, 0 } };
    sregs.interrupt_bitmap[2] = 0xdead;

    const regions = try gpa.alloc(Snapshot.Region, 2);
    errdefer gpa.free(regions);
    regions[0] = .{ .addr = 0, .bytes = try gpa.dupe(u8, &[_]u8{0xab} ** 4096) };
    regions[1] = .{ .addr = 0x1_0000_0000, .bytes = try gpa.dupe(u8, &[_]u8{0xcd} ** 16) };

    return .{
        .cpu_bits = 64,
        .regs = std.mem.zeroInit(abi.kvm_regs, .{
            .rax = 1,
            .rbx = 2,
            .r15 = 0xf,
            .rip = 0x10_0000,
            .rflags = 0x202,
        }),
        .sregs = sregs,
        .regions = regions,
        .gpa = gpa,
    };
}

test "a snapshot round-trips through bytes" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();

    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    var back = try Snapshot.fromBytes(testing.allocator, bytes);
    defer back.deinit();

    try testing.expectEqual(64, back.cpu_bits);
    try testing.expectEqual(snap.regs, back.regs);
    try testing.expectEqual(snap.sregs, back.sregs);
    try testing.expectEqual(2, back.regions.len);
    try testing.expectEqual(0x1_0000_0000, back.regions[1].addr);
    try testing.expectEqualSlices(u8, snap.regions[0].bytes, back.regions[0].bytes);
    try testing.expectEqual(4096 + 16, back.memorySize());
}

test "MSRs and debug registers survive the round trip, and version 1 still reads" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    snap.msrs = try testing.allocator.dupe(abi.kvm_msr_entry, &.{
        .{ .index = 0xc000_0082, .reserved = 0, .data = 0xffff_8000_0010_0000 },
        .{ .index = 0x10, .reserved = 0, .data = 12345 },
    });
    snap.debugregs[4] = 0xffff_4ff0;
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    var back = try Snapshot.fromBytes(testing.allocator, bytes);
    defer back.deinit();
    try testing.expectEqualSlices(abi.kvm_msr_entry, snap.msrs, back.msrs);
    try testing.expectEqual(snap.debugregs, back.debugregs);

    // Version 1: the same file less the MSR count, the MSRs, the debug
    // registers and the FPU's presence byte, which sit just before the
    // region count.
    const tail = 4 + (8 + 8 + 4096) + (8 + 8 + 16);
    const cut = 4 + 2 * 12 + 6 * 8 + 1;
    const v1 = try testing.allocator.alloc(u8, bytes.len - cut);
    defer testing.allocator.free(v1);
    const head = bytes.len - tail - cut;
    @memcpy(v1[0..head], bytes[0..head]);
    @memcpy(v1[head..], bytes[bytes.len - tail ..]);
    std.mem.writeInt(u32, v1[8..12], 1, .little);
    var old = try Snapshot.fromBytes(testing.allocator, v1);
    defer old.deinit();
    try testing.expectEqual(0, old.msrs.len);
    try testing.expectEqual(snap.regs, old.regs);
    try testing.expectEqual(2, old.regions.len);
}

test "segment details survive the round trip" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    var back = try Snapshot.fromBytes(testing.allocator, bytes);
    defer back.deinit();

    // The bits that decide whether the guest can run at all.
    try testing.expectEqual(1, back.sregs.cs.l);
    try testing.expectEqual(0xffff_ffff, back.sregs.cs.limit);
    try testing.expectEqual(0x08, back.sregs.cs.selector);
    try testing.expectEqual(0x9000, back.sregs.cr3);
    try testing.expectEqual(31, back.sregs.gdt.limit);
    try testing.expectEqual(0xdead, back.sregs.interrupt_bitmap[2]);
}

test "bad magic is rejected" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    bytes[0] = 'X';
    try testing.expectError(Error.BadMagic, Snapshot.fromBytes(testing.allocator, bytes));
}

test "the FPU state survives the round trip" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    var f = std.mem.zeroes(abi.kvm_fpu);
    f.fcw = 0x37f;
    f.fsw = 0x3800;
    f.ftwx = 0x80;
    f.fpr[0][9] = 0x3f;
    f.xmm[15][15] = 0xaa;
    f.mxcsr = 0x1f80;
    f.last_ip = 0x1234;
    snap.fpu = f;
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    var back = try Snapshot.fromBytes(testing.allocator, bytes);
    defer back.deinit();
    try testing.expectEqual(f, back.fpu.?);
}

test "a version mismatch is rejected" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    std.mem.writeInt(u32, bytes[8..12], 99, .little);
    try testing.expectError(Error.VersionMismatch, Snapshot.fromBytes(testing.allocator, bytes));
}

test "truncation is an error, not a panic or a leak" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    for ([_]usize{ 0, 7, 12, 100, 300, bytes.len - 1 }) |cut| {
        try testing.expectError(Error.Truncated, Snapshot.fromBytes(testing.allocator, bytes[0..cut]));
    }
}

test "a lying region count fails on the missing data" {
    var snap = try sample(testing.allocator);
    defer snap.deinit();
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);

    // The count sits just before the two region records.
    const count_off = bytes.len - (8 + 8 + 4096) - (8 + 8 + 16) - 4;
    try testing.expectEqual(2, std.mem.readInt(u32, bytes[count_off..][0..4], .little));
    std.mem.writeInt(u32, bytes[count_off..][0..4], 0xffff_ffff, .little);

    // It must fail on the data that is not there, and free what it already
    // read -- the testing allocator catches the leak if it does not.
    try testing.expectError(Error.Truncated, Snapshot.fromBytes(testing.allocator, bytes));
}

test "restoring writes the captured memory back" {
    var mem = try GuestMemory.init(testing.allocator, 1 << 20);
    defer mem.deinit();

    const regions = try testing.allocator.alloc(Snapshot.Region, 1);
    regions[0] = .{ .addr = 0x1000, .bytes = try testing.allocator.dupe(u8, "restored") };
    var snap = Snapshot{
        .cpu_bits = 64,
        .regs = std.mem.zeroes(abi.kvm_regs),
        .sregs = std.mem.zeroes(abi.kvm_sregs),
        .regions = regions,
        .gpa = testing.allocator,
    };
    defer snap.deinit();

    try mem.write(0x1000, "XXXXXXXX");
    try snap.restoreMemory(&mem);
    try testing.expectEqualStrings("restored", try mem.slice(0x1000, 8));
    try testing.expectEqual(8, snap.memorySize());
}

test "a snapshot with an impossible CPU width is refused" {
    var snap = Snapshot{
        .cpu_bits = 64,
        .regs = std.mem.zeroes(abi.kvm_regs),
        .sregs = std.mem.zeroes(abi.kvm_sregs),
        .regions = &.{},
        .gpa = testing.allocator,
    };
    const bytes = try snap.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    // cpu_bits follows the magic and the version.
    std.mem.writeInt(u32, bytes[MAGIC.len + 4 ..][0..4], 48, .little);
    try testing.expectError(Error.BadField, Snapshot.fromBytes(testing.allocator, bytes));
}
