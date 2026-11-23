//! QEMU's fw_cfg as microvm has it (hw/nvram/fw_cfg.c, the I/O-port flavour
//! with DMA at 0x510; hw/i386/microvm.c and x86-common.c for what is in
//! it), for a Linux boot through qboot: the items microvm adds, what
//! x86_load_linux makes of a bzImage (the setup sectors with QEMU's header
//! patches, the protected-mode kernel, the command line), and the files --
//! bios-geometry, bootorder, etc/boot-fail-wait, etc/boot/kernel, etc/e820,
//! etc/fdt -- in QEMU's sorted order.
//!
//! etc/fdt is microvm's device tree, 1 MiB, which nothing on this boot
//! reads: it is listed with its size and reads as zeros.

const std = @import("std");
const Allocator = std.mem.Allocator;
const AddressSpace = @import("../../emu.zig").space.AddressSpace;

pub const PORT: u16 = 0x510;
pub const DMA_PORT: u16 = 0x514;

const K = struct {
    const signature = 0x00;
    const id = 0x01;
    const uuid = 0x02;
    const ram_size = 0x03;
    const nographic = 0x04;
    const nb_cpus = 0x05;
    const kernel_addr = 0x07;
    const kernel_size = 0x08;
    const boot_menu = 0x0e;
    const max_cpus = 0x0f;
    const kernel_data = 0x11;
    const cmdline_addr = 0x13;
    const cmdline_size = 0x14;
    const cmdline_data = 0x15;
    const setup_addr = 0x16;
    const setup_size = 0x17;
    const setup_data = 0x18;
    const file_dir = 0x19;
    const file_first = 0x20;
    const numa = 0x0d;
    const acpi_tables = 0x8000;
    const irq0_override = 0x8002;
    const hpet = 0x8004;
};

fn unhex(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

/// QEMU 11.1's etc/smbios/smbios-anchor for the pinned pc (an SMBIOS 2.8
/// entry point; SeaBIOS fills in the table's address and checksums).
const pc_smbios_anchor = unhex("5f534d5f001f020852000000000000005f444d495f00440100000000080028");
/// ... and etc/smbios/smbios-tables (type 0 is left to the BIOS): types 1
/// and 3 ("QEMU", "Standard PC (i440FX + PIIX, 1996)",
/// "pc-i440fx-11.1"), 4 (CPU 0, qemu64's CPUID), 16, 17 and 19 (128 MiB),
/// 32 and 127.
const pc_smbios_tables = unhex(
    "011b0001010203000000000000000000000000000000000006000051454d55005374616e64617264205043202869343430" ++
        "4658202b20504949582c2031393936290070632d6934343066782d31312e3100000316000301010200000303030200000000" ++
        "000000000051454d550070632d6934343066782d31312e310000042a00040103fe02b10f0600fdfb8b0703000000d007d007" ++
        "4101ffffffffffff0000000101010200010043505520300051454d550070632d6934343066782d31312e3100001017001001" ++
        "030600000200feff010000000000000000000000112800110010feffffffffff800009000100070200000002000000000000" ++
        "0000000000000000000044494d4d20300051454d550000131f001300000000ffff0100001001000000000000000000000000" ++
        "000000000000200b00200000000000000000007f04007f0000",
);
const ARCH_LOCAL: u16 = 0x8000;
const ENTRY_MASK: u16 = 0x3fff;
const INVALID: u16 = 0xffff;
/// FW_CFG_FILE_FIRST + the default 0x20 file slots.
const MAX_ENTRY = K.file_first + 0x20;
const DMA_SIGNATURE: u64 = 0x5145_4d55_2043_4647; // "QEMU CFG"

const CTL_ERROR: u32 = 1;
const CTL_READ: u32 = 2;
const CTL_SKIP: u32 = 4;
const CTL_SELECT: u32 = 8;
const CTL_WRITE: u32 = 0x10;

/// What changes as the guest reads: a snapshot's part.
pub const State = extern struct {
    cur_entry: u16 = INVALID,
    _pad: u16 = 0,
    cur_offset: u32 = 0,
    dma_addr: u64 = 0,
};

pub const FwCfg = struct {
    gpa: Allocator,
    /// [arch][key]: an item's bytes, null for one never added.
    entries: [2][MAX_ENTRY]?[]const u8 = .{ @splat(null), @splat(null) },
    /// What this owns (every non-null entry is a slice of one of these,
    /// or a constant).
    owned: std.ArrayList([]u8) = .empty,
    st: State = .{},
    space: *AddressSpace,
    /// The -kernel file, as given.
    kernel: []const u8 = "",

    pub const Error = error{ OutOfMemory, NotBzImage, UnsupportedRamSize };

    /// Whose items: microvm's for a Linux boot through qboot, or the pc's
    /// as SeaBIOS boots on it (X86-7).
    pub const Flavor = enum { microvm, pc };

    pub const Input = struct {
        flavor: Flavor = .microvm,
        /// microvm: the -kernel file, a bzImage, allocated with the
        /// allocator `create` is given: it becomes the FwCfg's, whatever
        /// happens. The pc has none.
        kernel: []u8 = &.{},
        cmdline: []const u8 = "",
        ram_size: u64,
    };

    pub fn create(gpa: Allocator, space: *AddressSpace, in: Input) Error!*FwCfg {
        const self = gpa.create(FwCfg) catch |e| {
            gpa.free(in.kernel);
            return e;
        };
        self.* = .{ .gpa = gpa, .space = space, .kernel = in.kernel };
        self.owned.append(gpa, in.kernel) catch |e| {
            gpa.free(in.kernel);
            gpa.destroy(self);
            return e;
        };
        errdefer self.destroy();
        try self.fill(in);
        return self;
    }

    pub fn destroy(self: *FwCfg) void {
        for (self.owned.items) |b| self.gpa.free(b);
        self.owned.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn own(self: *FwCfg, n: usize) Error![]u8 {
        const b = try self.gpa.alloc(u8, n);
        errdefer self.gpa.free(b);
        try self.owned.append(self.gpa, b);
        return b;
    }

    fn put(self: *FwCfg, key: u16, data: []const u8) void {
        self.entries[@intFromBool(key & ARCH_LOCAL != 0)][key & ENTRY_MASK] = data;
    }

    fn putInt(self: *FwCfg, key: u16, comptime T: type, v: T) Error!void {
        const b = try self.own(@sizeOf(T));
        std.mem.writeInt(T, b[0..@sizeOf(T)], v, .little);
        self.put(key, b);
    }

    fn fill(self: *FwCfg, in: Input) Error!void {
        switch (in.flavor) {
            .microvm => try self.fillMicrovm(in),
            .pc => try self.fillPc(in),
        }
    }

    /// The pc as machines/x86-pc-seabios.json pins it (QEMU 11.1's
    /// pc-i440fx-11.1 with acpi=off, hpet=off, graphics=off, the kvmvapic
    /// ROM off, -boot menu=on, one CPU): fw_cfg_arch_create, pc_memory_init's
    /// e820 (the RAM and, for a 40-bit physical address, the AMD
    /// HyperTransport hole), fw_cfg_build_smbios's tables. The SMBIOS
    /// tables are QEMU's bytes for this machine with 128 MiB, as a
    /// fw_cfg dump of QEMU shows them; another size is refused.
    fn fillPc(self: *FwCfg, in: Input) Error!void {
        if (in.ram_size != 128 << 20) return Error.UnsupportedRamSize;
        self.put(K.signature, "QEMU");
        self.put(K.uuid, &([_]u8{0} ** 16));
        try self.putInt(K.nographic, u16, 1);
        try self.putInt(K.boot_menu, u16, 1);
        try self.putInt(K.id, u32, 3); // traditional and DMA
        try self.putInt(K.nb_cpus, u16, 1);
        try self.putInt(K.max_cpus, u16, 1);
        try self.putInt(K.ram_size, u64, in.ram_size);
        self.put(K.numa, &([_]u8{0} ** 16));
        self.put(K.acpi_tables, "");
        try self.putInt(K.irq0_override, u32, 1);
        // struct hpet_fw_config with count = UINT8_MAX: no HPET.
        const hpet = try self.own(121);
        @memset(hpet, 0);
        hpet[0] = 0xff;
        self.put(K.hpet, hpet);

        const e820 = try self.own(40);
        std.mem.writeInt(u64, e820[0..8], 0xfd_0000_0000, .little); // AMD_HT_START
        std.mem.writeInt(u64, e820[8..16], 0x3_0000_0000, .little);
        std.mem.writeInt(u32, e820[16..20], 2, .little); // E820_RESERVED
        std.mem.writeInt(u64, e820[20..28], 0, .little);
        std.mem.writeInt(u64, e820[28..36], in.ram_size, .little);
        std.mem.writeInt(u32, e820[36..40], 1, .little); // E820_RAM
        try self.putFiles(&.{
            .{ .name = "bios-geometry", .data = "" },
            .{ .name = "bootorder", .data = "" },
            .{ .name = "etc/boot-fail-wait", .data = "\xff\xff\xff\xff" },
            .{ .name = "etc/e820", .data = e820 },
            .{ .name = "etc/smbios/smbios-anchor", .data = &pc_smbios_anchor },
            .{ .name = "etc/smbios/smbios-tables", .data = &pc_smbios_tables },
        });
    }

    const File = struct { name: []const u8, data: []const u8 };

    /// The files, in the order given (QEMU's sorted order), and the
    /// directory.
    fn putFiles(self: *FwCfg, files: []const File) Error!void {
        const dir = try self.own(4 + 64 * files.len);
        @memset(dir, 0);
        std.mem.writeInt(u32, dir[0..4], @intCast(files.len), .big);
        for (files, 0..) |f, i| {
            const e = dir[4 + 64 * i ..][0..64];
            std.mem.writeInt(u32, e[0..4], @intCast(f.data.len), .big);
            std.mem.writeInt(u16, e[4..6], @intCast(K.file_first + i), .big);
            @memcpy(e[8..][0..f.name.len], f.name);
            self.put(@intCast(K.file_first + i), f.data);
        }
        self.put(K.file_dir, dir);
    }

    fn fillMicrovm(self: *FwCfg, in: Input) Error!void {
        // fw_cfg_common_realize and microvm_memory_init.
        self.put(K.signature, "QEMU");
        self.put(K.uuid, &([_]u8{0} ** 16));
        try self.putInt(K.nographic, u16, 0);
        try self.putInt(K.boot_menu, u16, 0);
        try self.putInt(K.id, u32, 3); // traditional and DMA
        try self.putInt(K.nb_cpus, u16, 1);
        try self.putInt(K.max_cpus, u16, 1);
        try self.putInt(K.ram_size, u64, in.ram_size);
        try self.putInt(K.irq0_override, u32, 1);

        // x86_load_linux, for a "High and recent kernel" (protocol 2.02+).
        const k = in.kernel;
        if (k.len < 0x260 or std.mem.readInt(u32, k[0x202..0x206], .little) != 0x5372_6448) return Error.NotBzImage;
        const protocol = std.mem.readInt(u16, k[0x206..0x208], .little);
        if (protocol < 0x202 or k[0x211] & 1 == 0) return Error.NotBzImage;
        const real_addr: u32 = 0x10000;
        const cmdline_addr: u32 = 0x20000;
        const prot_addr: u32 = 0x100000;
        var setup_sects: usize = k[0x1f1];
        if (setup_sects == 0) setup_sects = 4;
        const setup_size = (setup_sects + 1) * 512;
        if (setup_size > k.len) return Error.NotBzImage;

        try self.putInt(K.cmdline_addr, u32, cmdline_addr);
        try self.putInt(K.cmdline_size, u32, @intCast(in.cmdline.len + 1));
        const cmd = try self.own(in.cmdline.len + 1);
        @memcpy(cmd[0..in.cmdline.len], in.cmdline);
        cmd[in.cmdline.len] = 0;
        self.put(K.cmdline_data, cmd);

        // The header (the first 8 KiB, or the file) as QEMU patches it,
        // over the setup sectors.
        const setup = try self.own(setup_size);
        @memcpy(setup, k[0..setup_size]);
        const hdr_len = @min(8192, k.len);
        var header: [8192]u8 = @splat(0);
        @memcpy(header[0..hdr_len], k[0..hdr_len]);
        std.mem.writeInt(u32, header[0x228..0x22c], cmdline_addr, .little);
        if (std.mem.indexOf(u8, in.cmdline, "vga=") != null) return Error.NotBzImage; // not modelled
        header[0x210] = 0xb0; // loader type: QEMU
        header[0x211] |= 0x80; // CAN_USE_HEAP
        std.mem.writeInt(u16, header[0x224..0x226], @truncate(cmdline_addr - real_addr - 0x200), .little);
        const n = @min(header.len, setup_size);
        @memcpy(setup[0..n], header[0..n]);

        try self.putInt(K.kernel_addr, u32, prot_addr);
        try self.putInt(K.kernel_size, u32, @intCast(k.len - setup_size));
        self.put(K.kernel_data, k[setup_size..]);
        try self.putInt(K.setup_addr, u32, real_addr);
        try self.putInt(K.setup_size, u32, @intCast(setup_size));
        self.put(K.setup_data, setup);

        // The files, sorted by name (fw_cfg_add_file_callback's insertion).
        const e820 = try self.own(20);
        std.mem.writeInt(u64, e820[0..8], 0, .little);
        std.mem.writeInt(u64, e820[8..16], in.ram_size, .little);
        std.mem.writeInt(u32, e820[16..20], 1, .little);
        const fdt = try self.own(1 << 20);
        @memset(fdt, 0);
        try self.putFiles(&.{
            .{ .name = "bios-geometry", .data = "" },
            .{ .name = "bootorder", .data = "" },
            .{ .name = "etc/boot-fail-wait", .data = "\xff\xff\xff\xff" },
            .{ .name = "etc/boot/kernel", .data = k },
            .{ .name = "etc/e820", .data = e820 },
            .{ .name = "etc/fdt", .data = fdt },
        });
    }

    pub fn reset(self: *FwCfg) void {
        self.st = .{};
    }

    fn select(self: *FwCfg, key: u16) void {
        self.st.cur_offset = 0;
        self.st.cur_entry = if (key & ENTRY_MASK >= MAX_ENTRY) INVALID else key;
    }

    fn entry(self: *const FwCfg) ?[]const u8 {
        const c = self.st.cur_entry;
        if (c == INVALID) return null;
        return self.entries[@intFromBool(c & ARCH_LOCAL != 0)][c & ENTRY_MASK];
    }

    /// fw_cfg_data_read: the next `size` bytes, big-endian, zero-padded.
    fn dataRead(self: *FwCfg, size: u8) u64 {
        var v: u64 = 0;
        const e = self.entry() orelse return 0;
        if (self.st.cur_offset >= e.len) return 0;
        var left = size;
        while (true) {
            v = (v << 8) | e[self.st.cur_offset];
            self.st.cur_offset += 1;
            left -= 1;
            if (left == 0 or self.st.cur_offset >= e.len) break;
        }
        if (left != 0) v <<= @intCast(8 * @as(u32, left));
        return v;
    }

    /// The selector and data ports (0x510, 0x511): a 16-bit write selects,
    /// a byte read reads.
    pub fn portRead(self: *FwCfg, off: u64, size: u8) u64 {
        _ = off;
        if (size != 1) return 0;
        return self.dataRead(1);
    }

    pub fn portWrite(self: *FwCfg, off: u64, size: u8, v: u64) void {
        _ = off;
        if (size == 2) self.select(@truncate(v));
    }

    /// The DMA address register (0x514-0x51b): reads give "QEMU CFG"; it
    /// is a big-endian device, so a guest's 32-bit OUT arrives swapped.
    pub fn dmaRead(self: *FwCfg, off: u64, size: u8) u64 {
        _ = self;
        if (off + size > 8) return 0;
        const shift: u6 = @intCast((8 - off - size) * 8);
        const v = DMA_SIGNATURE >> shift;
        const be = if (size == 8) v else v & ((@as(u64, 1) << @intCast(size * 8)) - 1);
        return switch (size) {
            1 => be,
            2 => @byteSwap(@as(u16, @truncate(be))),
            4 => @byteSwap(@as(u32, @truncate(be))),
            8 => @byteSwap(be),
            else => 0,
        };
    }

    pub fn dmaWrite(self: *FwCfg, off: u64, size: u8, v_in: u64) void {
        if (size == 4) {
            const v: u64 = @byteSwap(@as(u32, @truncate(v_in)));
            if (off == 0) {
                self.st.dma_addr = v << 32;
            } else if (off == 4) {
                self.st.dma_addr |= v;
                self.transfer();
            }
        } else if (size == 8 and off == 0) {
            self.st.dma_addr = @byteSwap(v_in);
            self.transfer();
        }
    }

    fn rd(self: *FwCfg, pa: u64, buf: []u8) bool {
        self.space.readBytes(pa, buf) catch return false;
        return true;
    }

    fn wr(self: *FwCfg, pa: u64, buf: []const u8) bool {
        self.space.writeBytesHooked(pa, buf) catch return false;
        return true;
    }

    /// fw_cfg_dma_transfer.
    fn transfer(self: *FwCfg) void {
        const at = self.st.dma_addr;
        self.st.dma_addr = 0;
        var raw: [16]u8 = undefined;
        if (!self.rd(at, &raw)) {
            _ = self.wr(at, &.{ 0, 0, 0, 1 });
            return;
        }
        var control = std.mem.readInt(u32, raw[0..4], .big);
        var length = std.mem.readInt(u32, raw[4..8], .big);
        var addr = std.mem.readInt(u64, raw[8..16], .big);
        if (control & CTL_SELECT != 0) self.select(@truncate(control >> 16));
        const e = self.entry();
        var read = false;
        var write = false;
        if (control & CTL_READ != 0) {
            read = true;
        } else if (control & CTL_WRITE != 0) {
            write = true;
        } else if (control & CTL_SKIP == 0) length = 0;
        control = 0;
        while (length > 0 and control & CTL_ERROR == 0) {
            var len: u32 = undefined;
            if (e == null or self.st.cur_offset >= e.?.len) {
                len = length;
                if (read) {
                    self.space.fillBytesHooked(addr, 0, len) catch {
                        control |= CTL_ERROR;
                    };
                }
                if (write) control |= CTL_ERROR;
            } else {
                const d = e.?;
                len = @min(length, @as(u32, @intCast(d.len)) - self.st.cur_offset);
                if (read and !self.wr(addr, d[self.st.cur_offset..][0..len])) control |= CTL_ERROR;
                // Nothing here is writable.
                if (write) control |= CTL_ERROR;
                self.st.cur_offset += len;
            }
            addr +%= len;
            length -= len;
        }
        var out: [4]u8 = undefined;
        std.mem.writeInt(u32, &out, control, .big);
        _ = self.wr(at, &out);
    }
};

test "fw_cfg: the data port reads an item a byte at a time" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    var k: [0x1400]u8 = @splat(0);
    std.mem.writeInt(u32, k[0x202..0x206], 0x5372_6448, .little);
    std.mem.writeInt(u16, k[0x206..0x208], 0x20f, .little);
    k[0x211] = 1;
    k[0x1f1] = 1;
    const f = try FwCfg.create(std.testing.allocator, &space, .{ .kernel = try std.testing.allocator.dupe(u8, &k), .ram_size = 128 << 20 });
    defer f.destroy();
    f.portWrite(0, 2, K.signature);
    try std.testing.expectEqual(@as(u64, 'Q'), f.portRead(1, 1));
    try std.testing.expectEqual(@as(u64, 'E'), f.portRead(1, 1));
    f.portWrite(0, 2, K.file_dir);
    for ([_]u8{ 0, 0, 0, 6 }) |b| try std.testing.expectEqual(@as(u64, b), f.portRead(1, 1));
    f.portWrite(0, 2, K.kernel_size);
    // 0x1400 bytes less two setup sectors, little-endian.
    for ([_]u8{ 0x00, 0x10, 0, 0 }) |b| try std.testing.expectEqual(@as(u64, b), f.portRead(1, 1));
    // The DMA register's signature, as a 32-bit IN of each half sees it.
    try std.testing.expectEqual(@as(u64, 0x554d_4551), f.dmaRead(0, 4));
}

test "fw_cfg: the pc's items" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    try std.testing.expectEqual(@as(usize, 31), pc_smbios_anchor.len);
    try std.testing.expectEqual(@as(usize, 324), pc_smbios_tables.len);
    const f = try FwCfg.create(std.testing.allocator, &space, .{ .flavor = .pc, .ram_size = 128 << 20 });
    defer f.destroy();
    f.portWrite(0, 2, K.file_dir);
    for ([_]u8{ 0, 0, 0, 6 }) |b| try std.testing.expectEqual(@as(u64, b), f.portRead(1, 1));
    f.portWrite(0, 2, K.nographic);
    try std.testing.expectEqual(@as(u64, 1), f.portRead(1, 1));
    try std.testing.expectError(error.UnsupportedRamSize, FwCfg.create(std.testing.allocator, &space, .{ .flavor = .pc, .ram_size = 64 << 20 }));
}
