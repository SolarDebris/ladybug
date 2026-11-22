//! KVM's register state and the interpreter's, side by side (PLAN.md M14,
//! X86-5): `kvm_regs`/`kvm_sregs` (and the MSRs and debug registers a
//! snapshot keeps) to an `Entry` the CPU loads, the reverse for putting a
//! vCPU in the reset state, and `View`, the architectural state both
//! sides can be read into and compared.
//!
//! Segments: KVM gives the descriptor's fields one by one; the CPU keeps
//! QEMU's attribute word, the descriptor's high dword with bits 8-23 in
//! place. An `unusable` KVM segment (a null selector loaded) is one whose
//! P bit is clear. CPL: KVM's is SS.DPL; the CPU's is `Sys.cpl` (0 in
//! real mode).

const std = @import("std");
const abi = @import("../../kvm/abi.zig");
const cpu_mod = @import("cpu.zig");
const decode = @import("decode.zig");
const F = @import("lift.zig").F;

const Cpu = cpu_mod.Cpu;
const State = cpu_mod.State;
const Entry = cpu_mod.Entry;
const SegInit = cpu_mod.SegInit;
const A = cpu_mod.A;
const Msr = Cpu.Msr;

pub const Seg = struct {
    sel: u16 = 0,
    base: u64 = 0,
    limit: u32 = 0,
    attr: u32 = 0,

    pub fn present(self: Seg) bool {
        return self.attr & A.p != 0;
    }
};

/// Everything a step is compared on.
pub const View = struct {
    /// In encoding order: rax rcx rdx rbx rsp rbp rsi rdi r8-r15.
    r: [16]u64 = @splat(0),
    rip: u64 = 0,
    rflags: u64 = 2,
    /// es cs ss ds fs gs.
    seg: [6]Seg = @splat(.{}),
    ldtr: Seg = .{},
    tr: Seg = .{},
    gdtr_base: u64 = 0,
    gdtr_limit: u32 = 0,
    idtr_base: u64 = 0,
    idtr_limit: u32 = 0,
    cr0: u64 = 0,
    cr2: u64 = 0,
    cr3: u64 = 0,
    cr4: u64 = 0,
    efer: u64 = 0,
    cpl: u2 = 0,

    /// The linear address of the next instruction.
    pub fn pc(self: View) u64 {
        const l = self.seg[cpu_mod.cs].base +% self.rip;
        return if (self.efer & cpu_mod.EFER.lma != 0) l else l & 0xffff_ffff;
    }

    /// The decoder's mode for the code at `pc`.
    pub fn codeMode(self: View) decode.Mode {
        const a = self.seg[cpu_mod.cs].attr;
        if (self.cr0 & 1 == 0) return .m16;
        if (self.efer & cpu_mod.EFER.lma != 0 and a & A.l != 0) return .m64;
        return if (a & A.db != 0) .m32 else .m16;
    }
};

pub const gpr_names = [16][]const u8{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
pub const seg_names = [6][]const u8{ "es", "cs", "ss", "ds", "fs", "gs" };

/// KVM's GPRs in encoding order.
pub fn gprsFromKvm(r: abi.kvm_regs) [16]u64 {
    return .{ r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15 };
}

pub fn gprsToKvm(g: [16]u64, r: *abi.kvm_regs) void {
    r.rax = g[0];
    r.rcx = g[1];
    r.rdx = g[2];
    r.rbx = g[3];
    r.rsp = g[4];
    r.rbp = g[5];
    r.rsi = g[6];
    r.rdi = g[7];
    r.r8 = g[8];
    r.r9 = g[9];
    r.r10 = g[10];
    r.r11 = g[11];
    r.r12 = g[12];
    r.r13 = g[13];
    r.r14 = g[14];
    r.r15 = g[15];
}

/// QEMU's attribute word for a KVM segment; an unusable one is not
/// present. Bits 19:16 stay clear: QEMU keeps a loaded descriptor's limit
/// bits there, but not a segment SYSCALL or SYSENTER makes, and KVM has
/// only the limit itself (`attr_flags` is what both have).
pub fn attrFromKvm(s: abi.kvm_segment) u32 {
    const present: u32 = if (s.unusable != 0) 0 else s.present & 1;
    return (@as(u32, s.type & 0xf) << 8) | (@as(u32, s.s & 1) << 12) | (@as(u32, s.dpl & 3) << 13) |
        (present << 15) | (@as(u32, s.avl & 1) << 20) | (@as(u32, s.l & 1) << 21) |
        (@as(u32, s.db & 1) << 22) | (@as(u32, s.g & 1) << 23);
}

/// The attribute bits KVM and QEMU both keep: not the limit's 19:16.
pub const attr_flags: u32 = 0x00f0_ff00;

pub fn segFromKvm(s: abi.kvm_segment) Seg {
    return .{ .sel = s.selector, .base = s.base, .limit = s.limit, .attr = attrFromKvm(s) };
}

pub fn segToKvm(s: SegInit) abi.kvm_segment {
    const a = s.attr;
    const present: u8 = @intCast((a >> 15) & 1);
    return .{
        .base = s.base,
        .limit = s.limit,
        .selector = s.sel,
        .type = @intCast((a >> 8) & 0xf),
        .present = present,
        .dpl = @intCast((a >> 13) & 3),
        .db = @intCast((a >> 22) & 1),
        .s = @intCast((a >> 12) & 1),
        .l = @intCast((a >> 21) & 1),
        .g = @intCast((a >> 23) & 1),
        .avl = @intCast((a >> 20) & 1),
        .unusable = present ^ 1,
        .padding = 0,
    };
}

fn segInit(s: Seg) SegInit {
    return .{ .sel = s.sel, .base = s.base, .limit = s.limit, .attr = s.attr };
}

pub fn viewFromKvm(r: abi.kvm_regs, s: abi.kvm_sregs) View {
    var v: View = .{
        .r = gprsFromKvm(r),
        .rip = r.rip,
        .rflags = r.rflags,
        .ldtr = segFromKvm(s.ldt),
        .tr = segFromKvm(s.tr),
        .gdtr_base = s.gdt.base,
        .gdtr_limit = s.gdt.limit,
        .idtr_base = s.idt.base,
        .idtr_limit = s.idt.limit,
        .cr0 = s.cr0,
        .cr2 = s.cr2,
        .cr3 = s.cr3,
        .cr4 = s.cr4,
        .efer = s.efer,
        .cpl = if (s.cr0 & 1 == 0) 0 else @intCast(s.ss.dpl & 3),
    };
    for ([_]abi.kvm_segment{ s.es, s.cs, s.ss, s.ds, s.fs, s.gs }, 0..) |seg, i| v.seg[i] = segFromKvm(seg);
    return v;
}

pub fn viewFromCpu(c: *const Cpu) View {
    const st = &c.state;
    const sy = &c.sys;
    var v: View = .{
        .r = st.r,
        .rip = st.rip,
        .rflags = st.rflags(),
        .ldtr = .{ .sel = sy.ldtr.sel, .base = sy.ldtr.base, .limit = sy.ldtr.limit, .attr = sy.ldtr.attr },
        .tr = .{ .sel = sy.tr.sel, .base = sy.tr.base, .limit = sy.tr.limit, .attr = sy.tr.attr },
        .gdtr_base = sy.gdtr_base,
        .gdtr_limit = sy.gdtr_limit,
        .idtr_base = sy.idtr_base,
        .idtr_limit = sy.idtr_limit,
        .cr0 = st.cr0,
        .cr2 = sy.cr2,
        .cr3 = sy.cr3,
        .cr4 = sy.cr4,
        .efer = st.efer,
        .cpl = if (st.cr0 & 1 == 0) 0 else @intCast(sy.cpl & 3),
    };
    for (0..6) |i| v.seg[i] = .{ .sel = st.seg_sel[i], .base = st.seg_base[i], .limit = st.seg_limit[i], .attr = st.seg_attr[i] };
    return v;
}

/// The entry state for a view (the GPRs, RIP, RFLAGS, the segments and
/// tables, the CRs, EFER, CPL), with DR6 and DR7 given.
pub fn entryFromView(v: View, dr6: u64, dr7: u64) Entry {
    var e: Entry = .{
        .r = v.r,
        .rip = v.rip,
        .rflags = v.rflags,
        .cpl = v.cpl,
        .ldtr = segInit(v.ldtr),
        .tr = segInit(v.tr),
        .gdtr = .{ .base = v.gdtr_base, .limit = v.gdtr_limit },
        .idtr = .{ .base = v.idtr_base, .limit = v.idtr_limit },
        .cr0 = v.cr0,
        .cr2 = v.cr2,
        .cr3 = v.cr3,
        .cr4 = v.cr4,
        .efer = v.efer,
        .dr6 = dr6,
        .dr7 = dr7,
    };
    for (0..6) |i| e.segs[i] = segInit(v.seg[i]);
    return e;
}

/// Put KVM's state in the CPU: the registers, the MSRs a snapshot keeps
/// (the ones the CPU models), DR0-DR3, DR6, DR7, and the TSC (the CPU's
/// clock then reads on from it).
pub fn loadCpu(c: *Cpu, regs: abi.kvm_regs, sregs: abi.kvm_sregs, msrs: []const abi.kvm_msr_entry, debugregs: [6]u64) void {
    c.load(entryFromView(viewFromKvm(regs, sregs), debugregs[4], debugregs[5]));
    const s = &c.sys;
    s.dr = debugregs[0..4].*;
    s.apic_base = sregs.apic_base;
    for (msrs) |m| switch (m.index) {
        // The CPU's TSC is the instructions retired plus `tsc_boot` plus
        // `tsc_adjust`: from here it is KVM's, counting on.
        Msr.tsc => s.tsc_adjust = m.data -% (c.last_retired + 1 + c.cfg.tsc_boot),
        Msr.sysenter_cs => s.sysenter_cs = m.data,
        Msr.sysenter_esp => s.sysenter_esp = m.data,
        Msr.sysenter_eip => s.sysenter_eip = m.data,
        Msr.pat => s.pat = m.data,
        Msr.star => s.star = m.data,
        Msr.lstar => s.lstar = m.data,
        Msr.cstar => s.cstar = m.data,
        Msr.fmask => s.fmask = m.data,
        Msr.kernel_gs_base => s.kernel_gs_base = m.data,
        // FS and GS bases are in the segments already, EFER in sregs.
        else => {},
    };
}

/// KVM's FPU state into the CPU's (`kvm_fpu`'s registers are in ST
/// order, its tag word abridged). FIP, FDP and the opcode are not QEMU's
/// to keep: FIP and FDP go to fpip/fpdp, FCS and FDS stay 0.
pub fn loadFpu(st: *State, f: abi.kvm_fpu) void {
    st.fpuc = f.fcw;
    st.fpstt = @truncate((f.fsw >> 11) & 7);
    st.fpus = f.fsw & ~@as(u16, 0x3800);
    for (&st.fptags, 0..) |*t, i| t.* = @intFromBool((f.ftwx >> @intCast(i)) & 1 == 0);
    for (0..8) |i| {
        const p: usize = (st.fpstt + i) & 7;
        st.fpr[p] = std.mem.readInt(u64, f.fpr[i][0..8], .little);
        st.fpr_se[p] = std.mem.readInt(u16, f.fpr[i][8..10], .little);
    }
    st.fpip = f.last_ip;
    st.fpdp = f.last_dp;
    for (0..16) |i| {
        st.xmm[2 * i] = std.mem.readInt(u64, f.xmm[i][0..8], .little);
        st.xmm[2 * i + 1] = std.mem.readInt(u64, f.xmm[i][8..16], .little);
    }
    st.mxcsr = f.mxcsr;
}

/// The CPU's FPU state as KVM's (what a step compares).
pub fn fpuFromState(st: *const State) abi.kvm_fpu {
    var f = std.mem.zeroes(abi.kvm_fpu);
    f.fcw = st.fpuc;
    f.fsw = st.fsw();
    for (st.fptags, 0..) |t, i| f.ftwx |= @as(u8, @intFromBool(t == 0)) << @intCast(i);
    for (0..8) |i| {
        const p: usize = (st.fpstt + i) & 7;
        std.mem.writeInt(u64, f.fpr[i][0..8], st.fpr[p], .little);
        std.mem.writeInt(u16, f.fpr[i][8..10], st.fpr_se[p], .little);
    }
    for (0..16) |i| {
        std.mem.writeInt(u64, f.xmm[i][0..8], st.xmm[2 * i], .little);
        std.mem.writeInt(u64, f.xmm[i][8..16], st.xmm[2 * i + 1], .little);
    }
    f.mxcsr = st.mxcsr;
    return f;
}

/// `e` as KVM's registers, over `sregs` (whose APIC base, CR8 and
/// interrupt bitmap stay).
pub fn kvmFromEntry(e: Entry, regs: *abi.kvm_regs, sregs: *abi.kvm_sregs) void {
    regs.* = std.mem.zeroes(abi.kvm_regs);
    gprsToKvm(e.r, regs);
    regs.rip = e.rip;
    regs.rflags = e.rflags | 2;
    const segs = [6]*abi.kvm_segment{ &sregs.es, &sregs.cs, &sregs.ss, &sregs.ds, &sregs.fs, &sregs.gs };
    for (segs, e.segs) |d, s| d.* = segToKvm(s);
    sregs.ss.dpl = e.cpl;
    sregs.ldt = segToKvm(e.ldtr);
    sregs.tr = segToKvm(e.tr);
    sregs.gdt = .{ .base = e.gdtr.base, .limit = @truncate(e.gdtr.limit), .padding = @splat(0) };
    sregs.idt = .{ .base = e.idtr.base, .limit = @truncate(e.idtr.limit), .padding = @splat(0) };
    sregs.cr0 = e.cr0;
    sregs.cr2 = e.cr2;
    sregs.cr3 = e.cr3;
    sregs.cr4 = e.cr4;
    sregs.efer = e.efer;
}

/// The qemu64 CPUID table (`Cpu.cpuid`) as KVM entries, so a guest under
/// KVM sees the CPU the interpreter models: the basic leaves to 0xd and
/// the extended ones to 0x8000000a, leaf 0xb's two subleaves.
pub fn qemu64Cpuid() [0xe + 0xb + 2]abi.kvm_cpuid_entry2 {
    var out: [0xe + 0xb + 2]abi.kvm_cpuid_entry2 = undefined;
    var n: usize = 0;
    const leaves = comptime blk: {
        var l: [0xe + 0xb]u32 = undefined;
        for (0..0xe) |i| l[i] = i;
        for (0..0xb) |i| l[0xe + i] = 0x8000_0000 + i;
        break :blk l;
    };
    for (leaves) |leaf| {
        const subs: []const u32 = if (leaf == 0xb) &.{ 0, 1, 2 } else &.{0};
        for (subs) |sub| {
            const r = Cpu.cpuid(leaf, sub);
            out[n] = .{
                .function = leaf,
                .index = sub,
                .flags = if (leaf == 0xb) 1 else 0, // KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                .eax = r[0],
                .ebx = r[1],
                .ecx = r[2],
                .edx = r[3],
                .padding = @splat(0),
            };
            n += 1;
        }
    }
    std.debug.assert(n == out.len);
    return out;
}

// -- what hardware and QEMU may differ on ----------------------------------------

/// The RFLAGS bits the SDM leaves undefined after `insn`: hardware's are
/// not QEMU's, so a step compares the rest. `count` is a shift's or
/// rotate's count before masking (null: not a shift).
pub fn undefinedFlags(insn: decode.Insn, count: ?u64) u64 {
    const all = F.cf | F.pf | F.af | F.zf | F.sf | F.of;
    return switch (insn.op) {
        .@"and", .@"or", .xor, .@"test" => F.af,
        .mul, .imul => F.sf | F.zf | F.af | F.pf,
        .div, .idiv => all,
        .bt, .bts, .btr, .btc => F.of | F.sf | F.af | F.pf,
        .bsf, .bsr, .tzcnt, .lzcnt => F.cf | F.of | F.sf | F.af | F.pf,
        .aaa, .aas => F.of | F.sf | F.zf | F.pf,
        .daa, .das => F.of,
        .aam, .aad => F.of | F.af | F.cf,
        .shl, .sal, .shr, .sar, .shld, .shrd => blk: {
            const c = maskedCount(insn, count);
            if (c == 0) break :blk 0;
            const size = opSize(insn);
            // A double shift past the operand size: the result and every
            // flag are undefined.
            if ((insn.op == .shld or insn.op == .shrd) and c > size) break :blk all;
            break :blk F.af | (if (c > 1) F.of else 0);
        },
        .rol, .ror, .rcl, .rcr => if (maskedCount(insn, count) > 1) F.of else 0,
        else => 0,
    };
}

fn maskedCount(insn: decode.Insn, count: ?u64) u64 {
    const c = count orelse return 0;
    return c & @as(u64, if (opSize(insn) == 64) 0x3f else 0x1f);
}

/// The operation's size in bits: a byte destination says 8 (not a count
/// in CL), otherwise the operand size.
pub fn opSize(insn: decode.Insn) u8 {
    if (insn.nops == 0) return insn.osize;
    return switch (insn.ops[0]) {
        .reg => |r| if (r.bits() == 8) 8 else insn.osize,
        .mem => |m| if (m.size == .byte) 8 else insn.osize,
        else => insn.osize,
    };
}

/// A shift's or rotate's count as the instruction will use it (before
/// the mask): its immediate, CL, or 1. Null if `insn` is not one.
pub fn shiftCount(insn: decode.Insn, rcx: u64) ?u64 {
    switch (insn.op) {
        .shl, .sal, .shr, .sar, .rol, .ror, .rcl, .rcr, .shld, .shrd => {},
        else => return null,
    }
    const ops = insn.operands();
    if (ops.len == 0) return 1;
    switch (ops[ops.len - 1]) {
        .imm => |i| return if (i.enc == 0) 1 else i.value & 0xff,
        .reg => |r| if (r == .cl) return rcx & 0xff,
        else => {},
    }
    // D0/D1: no count operand.
    return 1;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a segment survives KVM's form and back" {
    const s: SegInit = .{ .sel = 0x3b, .base = 0, .limit = 0xffff_ffff, .attr = 0x00af_fb00 };
    const k = segToKvm(s);
    try testing.expectEqual(@as(u8, 3), k.dpl);
    try testing.expectEqual(@as(u8, 1), k.l);
    try testing.expectEqual(@as(u8, 0xb), k.type);
    try testing.expectEqual(s.attr & attr_flags, attrFromKvm(k));
    // A null selector loaded: KVM says unusable, the CPU sees P clear.
    var u = k;
    u.unusable = 1;
    try testing.expectEqual(s.attr & attr_flags & ~A.p, attrFromKvm(u));
}

test "the reset entry goes to KVM and comes back" {
    var regs: abi.kvm_regs = undefined;
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    kvmFromEntry(Entry.reset, &regs, &sregs);
    try testing.expectEqual(@as(u64, 0xffff_0000), sregs.cs.base);
    try testing.expectEqual(@as(u16, 0xf000), sregs.cs.selector);
    try testing.expectEqual(@as(u64, 0x0006_0fb1), regs.rdx);
    const v = viewFromKvm(regs, sregs);
    const e = entryFromView(v, 0xffff_0ff0, 0x400);
    try testing.expectEqual(Entry.reset.r, e.r);
    try testing.expectEqual(Entry.reset.rip, e.rip);
    try testing.expectEqual(Entry.reset.segs, e.segs);
    try testing.expectEqual(Entry.reset.ldtr, e.ldtr);
    try testing.expectEqual(Entry.reset.tr, e.tr);
    try testing.expectEqual(Entry.reset.cr0, e.cr0);
    try testing.expectEqual(@as(u64, 0xffff_fff0), v.pc());
    try testing.expectEqual(decode.Mode.m16, v.codeMode());
}

test "CPL is SS.DPL in protected mode and 0 in real mode" {
    var regs = std.mem.zeroes(abi.kvm_regs);
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    sregs.ss.dpl = 3;
    try testing.expectEqual(@as(u2, 0), viewFromKvm(regs, sregs).cpl);
    sregs.cr0 = 0x8000_0011;
    regs.rax = 7;
    const v = viewFromKvm(regs, sregs);
    try testing.expectEqual(@as(u2, 3), v.cpl);
    try testing.expectEqual(@as(u64, 7), v.r[0]);
}

test "the flags the SDM leaves undefined" {
    const d = struct {
        fn f(bytes: []const u8) decode.Insn {
            return decode.decode(.m64, bytes) catch unreachable;
        }
    }.f;
    try testing.expectEqual(F.af, undefinedFlags(d(&.{ 0x48, 0x21, 0xc8 }), null)); // and rax, rcx
    try testing.expectEqual(F.cf | F.pf | F.af | F.zf | F.sf | F.of, undefinedFlags(d(&.{ 0x48, 0xf7, 0xf1 }), null)); // div rcx
    try testing.expectEqual(@as(u64, 0), undefinedFlags(d(&.{ 0x48, 0x01, 0xc8 }), null)); // add
    // shl rax, cl: count 0 changes nothing, 1 leaves OF defined, 2 not.
    const shl = d(&.{ 0x48, 0xd3, 0xe0 });
    try testing.expectEqual(@as(?u64, 0x40), shiftCount(shl, 0x40));
    try testing.expectEqual(@as(u64, 0), undefinedFlags(shl, shiftCount(shl, 0x40)));
    try testing.expectEqual(F.af, undefinedFlags(shl, shiftCount(shl, 1)));
    try testing.expectEqual(F.af | F.of, undefinedFlags(shl, shiftCount(shl, 2)));
    // ... and 32 is a count of 32 in 64 bits (CL is not the operand size).
    try testing.expectEqual(F.af | F.of, undefinedFlags(shl, shiftCount(shl, 32)));
    // shl eax, 1 (D1 /4)
    const shl1 = d(&.{ 0xd1, 0xe0 });
    try testing.expectEqual(@as(?u64, 1), shiftCount(shl1, 99));
    // rol al, 3
    const rol = d(&.{ 0xc0, 0xc0, 0x03 });
    try testing.expectEqual(@as(u8, 8), opSize(rol));
    try testing.expectEqual(F.of, undefinedFlags(rol, shiftCount(rol, 0)));
    // shld ax, cx, 20: past the operand size
    const shld = d(&.{ 0x66, 0x0f, 0xa4, 0xc8, 20 });
    try testing.expectEqual(F.cf | F.pf | F.af | F.zf | F.sf | F.of, undefinedFlags(shld, shiftCount(shld, 0)));
}

test "the qemu64 CPUID table for KVM" {
    const t = qemu64Cpuid();
    try testing.expectEqual(@as(u32, 0), t[0].function);
    try testing.expectEqual(@as(u32, 0xd), t[0].eax);
    var found = false;
    for (t) |e| if (e.function == 0x8000_0001) {
        try testing.expectEqual(@as(u32, 0x2193_fbfd), e.edx);
        found = true;
    };
    try testing.expect(found);
}
