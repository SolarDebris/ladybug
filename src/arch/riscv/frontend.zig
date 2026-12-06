//! RISC-V as a session runs it (`session.frontends`): a core entered in
//! M-mode as QEMU's virt enters a `-kernel` after its reset ROM, and a
//! Linux boot's firmware, device tree and that ROM. `For(32)` is RV32's
//! frontend, `For(64)` RV64's.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../core/loader.zig");
const session = @import("../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("disas.zig");
const cpu_mod = @import("cpu.zig");
const esp32c3 = @import("esp32c3.zig");
const regs = @import("../../frontend/gdbstub/regs.zig");

/// The frontend of an `XLEN`-bit hart.
pub fn For(comptime XLEN: u8) type {
    return struct {
        const xlen = XLEN;
        const Hart = cpu_mod.Hart(xlen);
        const W = Hart.W;

        pub const name = if (xlen == 64) "riscv64" else "riscv32";
        pub const arch_names = if (xlen == 64) "rv64imac, rv64gc" else "rv32imac, rv32gc";
        pub const Cpu = Hart.Cpu;
        pub const State = Hart.State;
        pub const status_reg = "mstatus";

        pub fn claims(desc: *const Machine) bool {
            return if (xlen == 64) desc.isRiscv64() else desc.isRiscv();
        }

        /// a1 is the device tree's address (the top of RAM less 2 MiB, aligned
        /// down to 2 MiB), a2 the fw_dynamic_info's.
        pub fn create(b: *Setup) session.Error!*Cpu {
            const desc = &b.s.desc;
            const opts = b.opts;
            const gpa = b.gpa;
            const cpu_name = if (desc.cpu.len == 0) cpu_mod.Model.known(xlen) else desc.cpu;
            const model = cpu_mod.Model.named(xlen, cpu_name) orelse {
                return b.fail("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, cpu_mod.Model.known(xlen) });
            };
            const ram = desc.flashRegion().?;
            const ram_end = @min(ram.base + ram.size, 0x1_0000_0000);
            const tb = desc.timebase;
            // A Linux boot, as QEMU's virt lays out -bios, -kernel and its device
            // tree: the firmware at the start of RAM, the kernel at the next 4 MiB
            // after it (2 MiB for RV64: riscv_calc_kernel_start_addr), the device
            // tree as high as RAM goes, on 2 MiB.
            const linux = desc.boot == .linux;
            var bios: []u8 = &.{};
            defer gpa.free(bios);
            var dtb_size: u64 = 2 << 20;
            var kernel_at = b.flash_base;
            if (linux) {
                if (desc.bios == null or desc.dtb == null) {
                    return b.fail("{s}: a RISC-V \"boot\": \"linux\" needs a \"bios\" and a \"dtb\"", .{opts.machine_path});
                }
                bios = try b.readBeside(desc.bios.?, 4 << 20, "firmware");
                kernel_at = std.mem.alignForward(u64, ram.base + bios.len, if (xlen == 64) 2 << 20 else 4 << 20);
                // QEMU's riscv_load_initrd: far enough above the kernel
                // that unpacking it does not reach it.
                if (desc.initrd != null) try b.loadInitrd(kernel_at + @min(ram.size / 2, 128 << 20));
                dtb_size = try b.dtbSize();
            }
            const fdt_at = (ram_end - dtb_size) & ~@as(u64, (2 << 20) - 1);
            // The ESP32-C3 (PLAN.md M20): its mask ROM, the machine's "bios", at
            // the reset vector, where the core starts; the image is the flash.
            if (model.esp32c3) {
                if (desc.bios == null) return b.fail("{s}: an esp32c3 machine needs its ROM as \"bios\"", .{opts.machine_path});
                bios = try b.readBeside(desc.bios.?, 0x60000 + 1, "ROM");
            }
            const cpu = Cpu.create(gpa, &b.s.sys.space, .{
                .model = model,
                .fdt_addr = fdt_at,
                .fault_log = opts.fault_log,
                .stop_on_fault = opts.stop_on_fault,
                .console = opts.console,
                .tick_ns = if (tb) |t| t.tick_ns else 1,
                .boot_ticks = if (tb) |t| t.boot_ticks else 0,
                .time_hz = if (tb) |t| t.count_hz else 10_000_000,
                .exact_time = tb != null,
                .aclint_base = if (desc.interrupt_controller) |ic| switch (ic.kind) {
                    .clint => ic.base,
                    .plic => ic.clint_base orelse 0x0200_0000,
                    else => null,
                } else null,
                .esp_matrix_base = if (model.esp32c3) esp32c3.BASE else null,
                .plic_base = if (desc.interrupt_controller) |ic| (if (ic.kind == .plic) ic.base else null) else null,
                .test_base = desc.test_device,
                .boot_entry = if (linux) ram.base else if (model.esp32c3) esp_reset else null,
                .harts = desc.cpus,
                .rom_start = desc.cpus > 1 and linux,
                .trace_fp = if (desc.fpu) |f| !std.mem.eql(u8, f, "none") else false,
            }) catch |e| {
                return b.fail("cannot create the {s} core: {t}", .{ cpu_name, e });
            };
            errdefer cpu.destroy(gpa);
            // Each raise of a PLIC source pends it, a line already high too
            // (sifive_plic_irq_request; PLAN.md M29 EX-2).
            if (cpu.cfg.plic_base != null) b.s.sys.repeat_raises = true;
            b.adopt(@This(), cpu);
            try b.loadImage(@This(), cpu, kernel_at);
            errdefer b.s.image.deinit();
            if (model.esp32c3) {
                b.s.sys.space.writeBytes(esp_reset, bios) catch |e| {
                    return b.fail("the ROM does not fit at 0x{x:0>8}: {t}", .{ esp_reset, e });
                };
            }
            if (linux) {
                b.s.sys.space.writeBytes(ram.base, bios) catch |e| {
                    return b.fail("the firmware does not fit at 0x{x:0>8}: {t}", .{ ram.base, e });
                };
                try b.loadDtb(@truncate(fdt_at));
                try resetRom(b, ram.base, fdt_at, kernel_at);
            }
            return cpu;
        }

        /// Hart `index` of a machine with several (PLAN.md M19): it shares hart
        /// 0's ACLINT and PLIC, and starts in the reset ROM as hart 0 does.
        pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
            if (primary.cfg.model.esp32c3) return b.fail("{s}: the ESP32-C3 has one core", .{b.opts.machine_path});
            if (b.s.desc.boot != .linux) return b.fail("{s}: several harts boot Linux only (\"boot\": \"linux\")", .{b.opts.machine_path});
            return Cpu.createSecondary(b.gpa, primary, index) catch |e| {
                return b.fail("cannot create hart {d}: {t}", .{ index, e });
            };
        }

        /// The ESP32-C3's reset vector, its ROM's start.
        const esp_reset: u64 = 0x4000_0000;

        /// QEMU's virt reset ROM at 0x1000 for -bios with -kernel
        /// (riscv_setup_rom_reset_vec): the six instructions (RV64's with LD),
        /// the firmware's address and the device tree's (64-bit), and the
        /// fw_dynamic_info OpenSBI reads through a2 -- XLEN-wide fields: magic
        /// "OSBI", version 2, the kernel's address, S-mode next, no options, boot
        /// hart 0.
        fn resetRom(b: *Setup, start: u64, fdt: u64, kernel: u64) session.Error!void {
            const code = [_]u32{
                0x00000297, 0x02828613, 0xf1402573,
                if (xlen == 64) 0x0202b583 else 0x0202a583, // lw/ld a1, 32(t0)
                if (xlen == 64) 0x0182b283 else 0x0182a283, // lw/ld t0, 24(t0)
                0x00028067,
            };
            const info = [_]W{ 0x4942534f, 2, @truncate(kernel), 1, 0, 0 };
            var bytes: [code.len * 4 + 16 + info.len * (xlen / 8)]u8 = undefined;
            for (code, 0..) |w, i| std.mem.writeInt(u32, bytes[i * 4 ..][0..4], w, .little);
            std.mem.writeInt(u64, bytes[24..32], start, .little);
            std.mem.writeInt(u64, bytes[32..40], fdt, .little);
            for (info, 0..) |w, i| std.mem.writeInt(W, bytes[40 + i * (xlen / 8) ..][0 .. xlen / 8], w, .little);
            b.s.sys.space.writeBytes(0x1000, &bytes) catch |e| {
                return b.fail("{s}: a RISC-V Linux boot wants the reset ROM at 0x1000: {t}", .{ b.opts.machine_path, e });
            };
        }

        pub fn elfArch(_: *const Cpu) loader.ElfArch {
            return if (xlen == 64) .riscv64 else .riscv32;
        }

        pub fn loadAddr(addr: u64) u64 {
            return addr;
        }

        /// At the image's entry point.
        pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
            return cpu.resetAt(entry);
        }

        pub fn status(cpu: *Cpu) u64 {
            return cpu.status();
        }

        pub fn traceFlags(cpu: *const Cpu) u32 {
            return cpu.traceFlags();
        }

        pub fn saveCore(cpu: *const Cpu) Cpu.Core {
            return cpu.saveCore();
        }

        pub fn listing(cpu: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
            const ext = cpu.cfg.model.ext;
            if (ext.f or ext.zbb) return disas.listingExt(xlen, ext, w, bytes, addr);
            if (xlen == 64) return disas.listing64(w, bytes, addr);
            try disas.listing(w, bytes, @truncate(addr));
        }

        /// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's RISC-V cpu
        /// feature in the ABI names, the machine- and supervisor-mode CSRs that
        /// hold state (GDB numbers CSR n as 65 + n), and the privilege level
        /// (the virtual feature's `priv`).
        pub const gdb = struct {
            pub const arch = if (xlen == 64) "riscv:rv64" else "riscv:rv32";
            /// GDB's RISC-V takes a watchpoint as stopping before the access, and
            /// steps over the access itself.
            pub const watch_before = true;

            /// Specials are CSR numbers; this one is the privilege level.
            const PRIV = 0x1000;

            const abi = [_][]const u8{
                "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "fp", "s1", "a0",  "a1",  "a2", "a3", "a4", "a5",
                "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
            };
            const cpu_regs = regs.named(&abi, "x", 0, .{ .name = "", .from = .zero }) ++
                [_]regs.Reg{.{ .name = "pc", .type = "code_ptr", .from = .{ .state = "pc" } }};
            const csr_list = [_]struct { []const u8, u16 }{
                .{ "sstatus", 0x100 }, .{ "sie", 0x104 },     .{ "stvec", 0x105 }, .{ "sscratch", 0x140 },
                .{ "sepc", 0x141 },    .{ "scause", 0x142 },  .{ "stval", 0x143 }, .{ "sip", 0x144 },
                .{ "satp", 0x180 },    .{ "mstatus", 0x300 }, .{ "misa", 0x301 },  .{ "medeleg", 0x302 },
                .{ "mideleg", 0x303 }, .{ "mie", 0x304 },     .{ "mtvec", 0x305 }, .{ "mscratch", 0x340 },
                .{ "mepc", 0x341 },    .{ "mcause", 0x342 },  .{ "mtval", 0x343 }, .{ "mip", 0x344 },
            };
            const csrs = csrs: {
                var out: [csr_list.len]regs.Reg = undefined;
                for (&out, csr_list) |*r, c| r.* = .{ .name = c[0], .regnum = 65 + c[1], .group = "csr", .from = .{ .special = c[1] } };
                break :csrs out;
            };
            const virtual = [_]regs.Reg{.{ .name = "priv", .regnum = 4161, .group = "system", .from = .{ .special = PRIV } }};
            pub const features = [_]regs.Feature{
                .{ .name = "org.gnu.gdb.riscv.cpu", .regs = &cpu_regs },
                .{ .name = "org.gnu.gdb.riscv.csr", .regs = &csrs },
                .{ .name = "org.gnu.gdb.riscv.virtual", .regs = &virtual },
            };

            pub fn read(cpu: *Cpu, id: u16) u64 {
                if (id == PRIV) return @intFromEnum(cpu.csr.priv);
                return cpu.debugCsr(id) orelse 0;
            }

            pub fn write(cpu: *Cpu, id: u16, v: u64) bool {
                if (id == PRIV) return false;
                return cpu.debugCsrWrite(id, @truncate(v));
            }
        };
    };
}
