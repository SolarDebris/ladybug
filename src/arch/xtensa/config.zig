//! Xtensa core configurations (PLAN.md M20, Xtensa): what QEMU's
//! target/xtensa/core-<name>/core-isa.h says about a core, through its
//! overlay_tool.h, as a comptime value the CPU and the lifter are generic
//! over. Three are modelled: dc233c (QEMU's lx60 board, Linux: windowed
//! registers, loops, MAC16, the full MMU), lx106 (the ESP8266's core:
//! CALL0 only, region protection, no MAC16, no DIV32) and esp32 (the
//! ESP32's LX6, Espressif's fork's core-esp32: 64 physical registers,
//! booleans, the single-precision FPU as coprocessor 0, region
//! protection, unaligned accesses done by the hardware).

const std = @import("std");

pub const IntType = enum { level, edge, nmi, software, timer, profiling };

pub const Mmu = enum {
    /// The full MMU with page table (ITLB/DTLB with autorefill ways).
    ptp,
    /// Region protection: 8 x 512 MiB regions, identity mapped.
    region,
};

pub const Config = struct {
    name: []const u8,
    /// Physical address registers: 32 with windows, 16 without.
    nareg: u32,
    windowed: bool,
    loops: bool,
    mac16: bool,
    mul16: bool,
    mul32: bool,
    mul32_high: bool,
    div32: bool,
    nsa: bool,
    minmax: bool,
    sext: bool,
    clamps: bool,
    extended_l32r: bool,
    s32c1i: bool,
    atomctl: bool,
    /// A data cache: S32C1I's ATOMCTL field then goes by the page's cache
    /// attribute, not always the bypass field's.
    dcache: bool = false,
    release_sync: bool,
    threadptr: bool,
    /// EXPSTATE, a user register.
    expstate: bool = false,
    /// The boolean registers (BR, SR 4): ANDB..., ANY4..., BF/BT, MOVF/MOVT.
    booleans: bool = false,
    /// The single-precision FPU of a DFPU core (XCHAL_HAVE_DFPU_SINGLE_ONLY:
    /// QEMU's xtensa_fpu_opcodes with the fpu2k arithmetic helpers) as
    /// coprocessor 0: f0-f15, FCR and FSR; the F64R_LO/F64R_HI/F64S user
    /// registers (their RUR/WUR are no-ops in QEMU).
    fpu: bool = false,
    /// S32NB.
    s32nb: bool = false,
    /// The cache instructions (DHWB ... IHI, III); none on a core without
    /// caches.
    cache_ops: bool = true,
    /// The disassembler shows RER's and WER's operands (the ESP32's binutils).
    er_operands: bool = false,
    /// Unaligned loads and stores are done by the hardware
    /// (XCHAL_UNALIGNED_LOAD_HW, no exception option): only the ops QEMU
    /// marks MO_ALIGN (L32AI, S32RI, S32C1I) have their address rounded down.
    unaligned_hw: bool = false,
    /// The ESP32-S3's TIE (PLAN.md M23, ESP-3): the vector unit's
    /// instructions as the fork's libisa tables decode them
    /// (gen/tie_esp32s3.zig) and translate_tie_esp32s3.c executes them (tie.zig);
    /// an encoding those tables do not decode is illegal, and format_32's
    /// (op0 14, 15) are 4 bytes long.
    tie: bool = false,
    /// SALT, SALTU (LX7).
    salt: bool = false,
    /// MEMCTL's writable bits (null: no MEMCTL).
    memctl_mask: ?u32 = null,
    coprocessor: bool,
    /// MISC0.. registers.
    nmisc: u32,
    /// IBREAKA/DBREAKA pairs.
    nibreak: u32,
    ndbreak: u32,
    mmu: Mmu,
    /// Interrupts: their number, levels and types.
    ninterrupt: u32,
    int_level: []const u8,
    int_type: []const IntType,
    /// Levels: the medium/high ones plus NMI (QEMU's nlevel).
    nlevel: u32,
    excm_level: u32,
    debug_level: u32,
    nmi_level: u32,
    /// CCOMPAREn's interrupt numbers.
    timerint: []const u8,
    /// The external interrupt lines, by board line number: the core's
    /// interrupt each drives.
    extint: []const u8,
    /// VECBASE out of reset, and the vectors' offsets from it.
    vecbase: u32,
    vec_kernel: u32,
    vec_user: u32,
    vec_double: u32,
    /// The window vectors' offset (dc233c), and level n's (index n, 2..7).
    vec_window: u32 = 0,
    vec_level: [8]u32,
    reset_vector: u32,
    /// The static vector select's other reset vector (XCHAL_RESET_VECTOR0;
    /// `reset_vector` is VECTOR1, selected out of reset), if any.
    reset_vector0: ?u32 = null,
    configid: [2]u32,
    clock_hz: u64,
    /// The special registers this core's ISA has (QEMU's -d cpu lists
    /// them), by number.
    srs: []const u8,
    /// The system ROM and RAM QEMU's xtfpga boards create for it.
    sysrom: u32,
    sysram: u32,

    pub fn levelMask(comptime self: Config, comptime level: u32) u32 {
        var m: u32 = 0;
        for (0..self.ninterrupt) |i| {
            if (self.int_level[i] == level) m |= @as(u32, 1) << @intCast(i);
        }
        return m;
    }

    pub fn typeMask(comptime self: Config, comptime t: IntType) u32 {
        var m: u32 = 0;
        for (0..self.ninterrupt) |i| {
            if (self.int_type[i] == t) m |= @as(u32, 1) << @intCast(i);
        }
        return m;
    }

    pub fn hasSr(comptime self: Config, sr: u8) bool {
        for (self.srs) |s| if (s == sr) return true;
        return false;
    }
};

/// Special register numbers.
pub const SR = struct {
    pub const LBEG = 0;
    pub const LEND = 1;
    pub const LCOUNT = 2;
    pub const SAR = 3;
    pub const BR = 4;
    pub const LITBASE = 5;
    pub const SCOMPARE1 = 12;
    pub const ACCLO = 16;
    pub const ACCHI = 17;
    pub const M0 = 32;
    pub const WINDOWBASE = 72;
    pub const WINDOWSTART = 73;
    pub const PTEVADDR = 83;
    pub const MMID = 89;
    pub const RASID = 90;
    pub const ITLBCFG = 91;
    pub const DTLBCFG = 92;
    pub const IBREAKENABLE = 96;
    pub const MEMCTL = 97;
    pub const CACHEATTR = 98;
    pub const ATOMCTL = 99;
    pub const DDR = 104;
    pub const IBREAKA0 = 128;
    pub const DBREAKA0 = 144;
    pub const DBREAKC0 = 160;
    pub const CONFIGID0 = 176;
    pub const EPC1 = 177;
    pub const DEPC = 192;
    pub const EPS2 = 194;
    pub const CONFIGID1 = 208;
    pub const EXCSAVE1 = 209;
    pub const ERACCESS = 95;
    pub const CPENABLE = 224;
    pub const INTSET = 226;
    pub const INTCLEAR = 227;
    pub const INTENABLE = 228;
    pub const PS = 230;
    pub const VECBASE = 231;
    pub const EXCCAUSE = 232;
    pub const DEBUGCAUSE = 233;
    pub const CCOUNT = 234;
    pub const PRID = 235;
    pub const ICOUNT = 236;
    pub const ICOUNTLEVEL = 237;
    pub const EXCVADDR = 238;
    pub const CCOMPARE0 = 240;
    pub const MISC0 = 244;
};

/// User registers.
pub const UR = struct {
    pub const EXPSTATE = 230;
    pub const THREADPTR = 231;
    pub const FCR = 232;
    pub const FSR = 233;
    pub const F64R_LO = 234;
    pub const F64R_HI = 235;
    pub const F64S = 236;
};

/// QEMU's dc233c, as `-M lx60 -cpu dc233c` runs it.
pub const dc233c: Config = .{
    .name = "dc233c",
    .nareg = 32,
    .windowed = true,
    .loops = true,
    .mac16 = true,
    .mul16 = true,
    .mul32 = true,
    .mul32_high = false,
    .div32 = true,
    .nsa = true,
    .minmax = true,
    .sext = true,
    .clamps = true,
    .extended_l32r = true,
    .s32c1i = true,
    .atomctl = true,
    .dcache = true,
    .release_sync = true,
    .threadptr = true,
    .coprocessor = true,
    .nmisc = 2,
    .nibreak = 2,
    .ndbreak = 2,
    .mmu = .ptp,
    .ninterrupt = 22,
    .int_level = &.{ 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 3, 3, 4, 5, 7, 1, 1, 1, 1, 1, 1, 3 },
    .int_type = &.{
        .level,    .level, .level, .level, .level, .level, .timer, .software, .level, .level, .timer,
        .software, .level, .timer, .nmi,   .edge,  .edge,  .edge,  .edge,     .edge,  .edge,  .edge,
    },
    .nlevel = 7,
    .excm_level = 3,
    .debug_level = 6,
    .nmi_level = 7,
    .timerint = &.{ 6, 10, 13 },
    .extint = &.{ 0, 1, 2, 3, 4, 5, 8, 9, 12, 14, 15, 16, 17, 18, 19, 20, 21 },
    .vecbase = 0x00002000,
    .vec_kernel = 0x300,
    .vec_user = 0x340,
    .vec_double = 0x3c0,
    .vec_window = 0,
    .vec_level = .{ 0, 0, 0x180, 0x1c0, 0x200, 0x240, 0x280, 0x2c0 },
    .reset_vector = 0xfe000000,
    .configid = .{ 0xc56707fe, 0x14404b21 },
    .clock_hz = 10_000_000,
    .srs = &.{
        SR.LBEG,          SR.LEND,         SR.LCOUNT,   SR.ACCLO,        SR.ACCHI,        SR.M0,           SR.M0 + 1,
        SR.M0 + 2,        SR.M0 + 3,       SR.PTEVADDR, SR.MMID,         SR.DDR,          SR.CONFIGID0,    SR.CONFIGID1,
        SR.INTSET,        SR.INTCLEAR,     SR.CCOUNT,   SR.PRID,         SR.ICOUNT,       SR.CCOMPARE0,    SR.CCOMPARE0 + 1,
        SR.CCOMPARE0 + 2, SR.VECBASE,      SR.EPC1,     SR.EPC1 + 1,     SR.EPC1 + 2,     SR.EPC1 + 3,     SR.EPC1 + 4,
        SR.EPC1 + 5,      SR.EPC1 + 6,     SR.EXCSAVE1, SR.EXCSAVE1 + 1, SR.EXCSAVE1 + 2, SR.EXCSAVE1 + 3, SR.EXCSAVE1 + 4,
        SR.EXCSAVE1 + 5,  SR.EXCSAVE1 + 6, SR.EPS2,     SR.EPS2 + 1,     SR.EPS2 + 2,     SR.EPS2 + 3,     SR.EPS2 + 4,
        SR.EPS2 + 5,      SR.EXCCAUSE,     SR.DEPC,     SR.EXCVADDR,     SR.WINDOWBASE,   SR.WINDOWSTART,  SR.SAR,
        SR.LITBASE,       SR.PS,           SR.MISC0,    SR.MISC0 + 1,    SR.INTENABLE,    SR.DBREAKA0,     SR.DBREAKC0,
        SR.DBREAKA0 + 1,  SR.DBREAKC0 + 1, SR.IBREAKA0, SR.IBREAKA0 + 1, SR.IBREAKENABLE, SR.ICOUNTLEVEL,  SR.DEBUGCAUSE,
        SR.RASID,         SR.ITLBCFG,      SR.DTLBCFG,  SR.CPENABLE,     SR.SCOMPARE1,    SR.ATOMCTL,
    },
    .sysrom = 0xfe000000,
    .sysram = 0x00000000,
    .expstate = true,
};

/// QEMU's lx106, as `-M lx60-nommu -cpu lx106` runs it.
pub const lx106: Config = .{
    .name = "lx106",
    .nareg = 16,
    .windowed = false,
    .loops = false,
    .mac16 = false,
    .mul16 = true,
    .mul32 = true,
    .mul32_high = false,
    .div32 = false,
    .nsa = true,
    .minmax = false,
    .sext = false,
    .clamps = false,
    .extended_l32r = true,
    .s32c1i = false,
    .atomctl = false,
    .release_sync = false,
    .threadptr = false,
    .coprocessor = false,
    .nmisc = 0,
    .nibreak = 1,
    .ndbreak = 1,
    .mmu = .region,
    .ninterrupt = 15,
    .int_level = &.{ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3 },
    .int_type = &.{ .level, .level, .level, .level, .level, .level, .timer, .software, .edge, .edge, .edge, .edge, .edge, .edge, .nmi },
    .nlevel = 3,
    .excm_level = 1,
    .debug_level = 2,
    .nmi_level = 3,
    .timerint = &.{6},
    .extint = &.{ 0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14 },
    .vecbase = 0x40000000,
    .vec_kernel = 0x30,
    .vec_user = 0x50,
    .vec_double = 0x70,
    .vec_level = .{ 0, 0, 0x10, 0x20, 0, 0, 0, 0 },
    .reset_vector = 0x50000000,
    .configid = .{ 0xc28cdafa, 0x1082b6f6 },
    .clock_hz = 40_000_000,
    .srs = &.{
        SR.MMID,     SR.DDR,          SR.CONFIGID0,    SR.CONFIGID1,  SR.INTSET,    SR.INTCLEAR, SR.CCOUNT,
        SR.PRID,     SR.ICOUNT,       SR.CCOMPARE0,    SR.VECBASE,    SR.EPC1,      SR.EPC1 + 1, SR.EPC1 + 2,
        SR.EXCSAVE1, SR.EXCSAVE1 + 1, SR.EXCSAVE1 + 2, SR.EPS2,       SR.EPS2 + 1,  SR.EXCCAUSE, SR.DEPC,
        SR.EXCVADDR, SR.SAR,          SR.LITBASE,      SR.PS,         SR.INTENABLE, SR.DBREAKA0, SR.DBREAKC0,
        SR.IBREAKA0, SR.IBREAKENABLE, SR.ICOUNTLEVEL,  SR.DEBUGCAUSE,
    },
    .sysrom = 0x50000000,
    .sysram = 0x60000000,
};

/// Espressif's fork's esp32 core (target/xtensa/core-esp32/core-isa.h), as
/// `-M esp32` runs it on both CPUs.
pub const esp32: Config = .{
    .name = "esp32",
    .nareg = 64,
    .windowed = true,
    .loops = true,
    .mac16 = true,
    .mul16 = true,
    .mul32 = true,
    .mul32_high = true,
    .div32 = true,
    .nsa = true,
    .minmax = true,
    .sext = true,
    .clamps = true,
    .extended_l32r = false,
    .s32c1i = true,
    .atomctl = true,
    .release_sync = true,
    .threadptr = true,
    .expstate = true,
    .booleans = true,
    .fpu = true,
    .s32nb = true,
    .cache_ops = false,
    .er_operands = true,
    .unaligned_hw = true,
    .memctl_mask = 0x7,
    .coprocessor = true,
    .nmisc = 4,
    .nibreak = 2,
    .ndbreak = 2,
    .mmu = .region,
    .ninterrupt = 32,
    .int_level = &.{ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 7, 3, 5, 1, 1, 2, 2, 2, 3, 3, 4, 4, 5, 3, 4, 3, 4, 5 },
    .int_type = &.{
        .level,     .level, .level, .level, .level, .level, .timer, .software, .level, .level, .edge,
        .profiling, .level, .level, .nmi,   .timer, .timer, .level, .level,    .level, .level, .level,
        .edge,      .level, .level, .level, .level, .level, .edge,  .software, .edge,  .level,
    },
    .nlevel = 7,
    .excm_level = 3,
    .debug_level = 6,
    .nmi_level = 7,
    .timerint = &.{ 6, 15, 16 },
    .extint = &.{ 0, 1, 2, 3, 4, 5, 8, 9, 10, 12, 13, 14, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30, 31 },
    .vecbase = 0x40000000,
    .vec_kernel = 0x300,
    .vec_user = 0x340,
    .vec_double = 0x3c0,
    .vec_window = 0,
    .vec_level = .{ 0, 0, 0x180, 0x1c0, 0x200, 0x240, 0x280, 0x2c0 },
    .reset_vector = 0x40000400,
    .reset_vector0 = 0x50000000,
    .configid = .{ 0xc2bcfffe, 0x1cc5fe96 },
    .clock_hz = 40_000_000,
    .srs = &.{
        SR.LBEG,          SR.LEND,         SR.LCOUNT,       SR.BR,           SR.ACCLO,        SR.ACCHI,        SR.M0,
        SR.M0 + 1,        SR.M0 + 2,       SR.M0 + 3,       SR.MMID,         SR.DDR,          SR.CONFIGID0,    SR.CONFIGID1,
        SR.INTSET,        SR.INTCLEAR,     SR.CCOUNT,       SR.PRID,         SR.ICOUNT,       SR.CCOMPARE0,    SR.CCOMPARE0 + 1,
        SR.CCOMPARE0 + 2, SR.VECBASE,      SR.EPC1,         SR.EPC1 + 1,     SR.EPC1 + 2,     SR.EPC1 + 3,     SR.EPC1 + 4,
        SR.EPC1 + 5,      SR.EPC1 + 6,     SR.EXCSAVE1,     SR.EXCSAVE1 + 1, SR.EXCSAVE1 + 2, SR.EXCSAVE1 + 3, SR.EXCSAVE1 + 4,
        SR.EXCSAVE1 + 5,  SR.EXCSAVE1 + 6, SR.EPS2,         SR.EPS2 + 1,     SR.EPS2 + 2,     SR.EPS2 + 3,     SR.EPS2 + 4,
        SR.EPS2 + 5,      SR.EXCCAUSE,     SR.DEPC,         SR.EXCVADDR,     SR.WINDOWBASE,   SR.WINDOWSTART,  SR.MEMCTL,
        SR.SAR,           SR.PS,           SR.MISC0,        SR.MISC0 + 1,    SR.MISC0 + 2,    SR.MISC0 + 3,    SR.INTENABLE,
        SR.DBREAKA0,      SR.DBREAKC0,     SR.DBREAKA0 + 1, SR.DBREAKC0 + 1, SR.IBREAKA0,     SR.IBREAKA0 + 1, SR.IBREAKENABLE,
        SR.ICOUNTLEVEL,   SR.DEBUGCAUSE,   SR.CPENABLE,     SR.SCOMPARE1,    SR.ATOMCTL,
    },
    .sysrom = 0x40000000,
    .sysram = 0x3ffae000,
};

/// Espressif's fork's esp32s3 core (target/xtensa/core-esp32s3/core-isa.h),
/// as `-M esp32s3` runs it on both CPUs (PLAN.md M23, ESP-3): the ESP32's
/// LX6 options but for the double-precision accelerator's user registers and
/// EXPSTATE, plus LX7's SALT/SALTU and ERACCESS, and the TIE (the vector
/// unit: Q0-Q7, the accumulators, the GPIO_OUT state).
pub const esp32s3: Config = blk: {
    var c = esp32;
    c.name = "esp32s3";
    c.expstate = false;
    c.tie = true;
    c.salt = true;
    c.configid = .{ 0xc2f0fffe, 0x23090f1f };
    c.srs = esp32.srs ++ &[_]u8{SR.ERACCESS};
    break :blk c;
};

pub const all = [_]Config{ dc233c, lx106, esp32, esp32s3 };

pub fn named(name: []const u8) ?Config {
    inline for (all) |c| if (std.mem.eql(u8, c.name, name)) return c;
    return null;
}
