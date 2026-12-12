//! Machine descriptions: a JSON file saying what a board is.
//!
//! QEMU compiles every machine into the binary; adding a board means a patch
//! and a rebuild. Here a machine is data -- memory map, peripherals, and the
//! plugins that implement them -- so describing a new board is writing a
//! file. An example:
//!
//!     {
//!       "name": "lm3s6965evb",
//!       "arch": "armv7m",
//!       "cpu": "cortex-m3",
//!       "memory": [
//!         { "name": "flash", "kind": "rom", "base": "0x00000000", "size": "0x40000" },
//!         { "name": "sram",  "kind": "ram", "base": "0x20000000", "size": "0x10000" }
//!       ],
//!       "flash": "flash",
//!       "vector_table": "0x00000000",
//!       "peripherals": [
//!         { "name": "uart0", "plugin": "uart", "model": "pl011",
//!           "base": "0x4000c000", "size": "0x1000", "irq": 5, "args": {} }
//!       ],
//!       "unmapped": "log"
//!     }
//!
//! Addresses and sizes may be JSON numbers or strings (`"0x4000c000"`,
//! `"64K"`), since nobody reads a memory map in decimal.

const std = @import("std");
const hostio = @import("../emu/io/hostio.zig");
const netdev = @import("../emu/io/netdev.zig");
const usbdev = @import("../emu/io/usbdev.zig");
const candev = @import("../emu/io/candev.zig");
const Allocator = std.mem.Allocator;

const UnmappedPolicy = @import("../emu/space.zig").UnmappedPolicy;
pub const Schedule = @import("../emu/schedule.zig").Schedule;
const inject = @import("../emu/modelling/inject.zig");

/// The most cores a machine may have (`Machine.cpus`).
pub const max_cpus = 8;

pub const MemKind = enum { ram, rom, alias };

/// One `"hle"` entry (PLAN.md M28 RH-2): a handler library and the
/// functions it replaces (`SYMBOL`, `SYMBOL=HANDLER`, `0xADDR=HANDLER`;
/// none: every handler whose symbol the image has).
pub const HleSpec = struct {
    library: []const u8,
    functions: []const []const u8 = &.{},
    args_json: []const u8 = "{}",
    /// An ELF to take the functions' addresses from, relative to the
    /// machine file (`"symbols"`): for an image without symbols of its own
    /// (a raw flash image built from that ELF).
    symbols: ?[]const u8 = null,
};

/// The `"interrupts"` block: a periodic IRQ trigger.
pub const Interrupts = struct {
    round_robin: bool = true,
    every: u64 = 1000,
    /// Specific IRQs (exception numbers) to cycle, or empty for all enabled.
    irqs: []const u32 = &.{},
};

/// The ARMv6-M cores, by machine-file `"cpu"` name.
pub const v6m_cpus = [_][]const u8{ "cortex-m0", "cortex-m0+", "cortex-m0plus", "cortex-m1" };

/// A `"cpu"` that names a core another way (PLAN.md M32 RE-4): the core
/// with its FPU spelled out (`cortex-m4f`), an SVD's `<cpu>` (`CM4`), or the
/// part (`STM32F407`, `nRF52840`, `RP2040`), as agents and SDKs write it.
/// `name` is matched without regard to case, whole (`exact`) or as a prefix
/// of the part number (`STM32F407VGTx`); the machine gets `core`, so
/// `--json`, traces and snapshots name the core. `fpu_none`: the part's
/// core has no FPU (an nRF52810's Cortex-M4), as `"fpu": "none"` unless the
/// file gives its own.
pub const CpuAlias = struct { name: []const u8, core: []const u8, exact: bool = false, fpu_none: bool = false };

pub const cpu_aliases = [_]CpuAlias{
    // The core, as written with its FPU or as an SVD's <cpu> says it.
    .{ .name = "cortex-m4f", .core = "cortex-m4", .exact = true },
    .{ .name = "cortex-m7f", .core = "cortex-m7", .exact = true },
    .{ .name = "cortex-m33f", .core = "cortex-m33", .exact = true },
    .{ .name = "cortex-m55f", .core = "cortex-m55", .exact = true },
    .{ .name = "cm0", .core = "cortex-m0", .exact = true },
    .{ .name = "cm0+", .core = "cortex-m0+", .exact = true },
    .{ .name = "cm0plus", .core = "cortex-m0+", .exact = true },
    .{ .name = "cm1", .core = "cortex-m1", .exact = true },
    .{ .name = "cm3", .core = "cortex-m3", .exact = true },
    .{ .name = "cm4", .core = "cortex-m4", .exact = true },
    .{ .name = "cm7", .core = "cortex-m7", .exact = true },
    .{ .name = "cm23", .core = "cortex-m23", .exact = true },
    .{ .name = "cm33", .core = "cortex-m33", .exact = true },
    .{ .name = "cm55", .core = "cortex-m55", .exact = true },
    // Parts, by the prefix of their part numbers (the longest wins).
    .{ .name = "stm32f0", .core = "cortex-m0" },
    .{ .name = "stm32f1", .core = "cortex-m3" },
    .{ .name = "stm32f2", .core = "cortex-m3" },
    .{ .name = "stm32l1", .core = "cortex-m3" },
    .{ .name = "stm32f3", .core = "cortex-m4" },
    .{ .name = "stm32f4", .core = "cortex-m4" },
    .{ .name = "stm32g4", .core = "cortex-m4" },
    .{ .name = "stm32l4", .core = "cortex-m4" },
    .{ .name = "stm32wb", .core = "cortex-m4" },
    .{ .name = "stm32wb0", .core = "cortex-m0+" }, // STM32WB05/06/07/09
    .{ .name = "stm32wba", .core = "cortex-m33" },
    .{ .name = "stm32wl", .core = "cortex-m4", .fpu_none = true },
    .{ .name = "stm32f7", .core = "cortex-m7" },
    .{ .name = "stm32h7", .core = "cortex-m7" },
    .{ .name = "stm32g0", .core = "cortex-m0+" },
    .{ .name = "stm32l0", .core = "cortex-m0+" },
    .{ .name = "stm32c0", .core = "cortex-m0+" },
    .{ .name = "stm32l5", .core = "cortex-m33" },
    .{ .name = "stm32u5", .core = "cortex-m33" },
    .{ .name = "stm32h5", .core = "cortex-m33" },
    .{ .name = "nrf51", .core = "cortex-m0" },
    .{ .name = "nrf52", .core = "cortex-m4" },
    .{ .name = "nrf52805", .core = "cortex-m4", .fpu_none = true },
    .{ .name = "nrf52810", .core = "cortex-m4", .fpu_none = true },
    .{ .name = "nrf52811", .core = "cortex-m4", .fpu_none = true },
    .{ .name = "nrf53", .core = "cortex-m33" },
    .{ .name = "nrf91", .core = "cortex-m33" },
    .{ .name = "rp2040", .core = "cortex-m0+" },
    .{ .name = "rp2350", .core = "cortex-m33" },
    .{ .name = "atsamd21", .core = "cortex-m0+" },
    .{ .name = "samd21", .core = "cortex-m0+" },
    .{ .name = "atsamd51", .core = "cortex-m4" },
    .{ .name = "samd51", .core = "cortex-m4" },
    .{ .name = "atsam3", .core = "cortex-m3" }, // SAM3X/A/U/S/N (the Due's ATSAM3X8E)
    .{ .name = "sam3", .core = "cortex-m3" },
    .{ .name = "mk64f", .core = "cortex-m4" }, // Kinetis K64F (MK64FN1M0)
    .{ .name = "k64f", .core = "cortex-m4" },
    .{ .name = "lm3s", .core = "cortex-m3" },
    .{ .name = "lpc11", .core = "cortex-m0" },
    .{ .name = "lpc11u6", .core = "cortex-m0+" },
    .{ .name = "lpc11e6", .core = "cortex-m0+" },
    .{ .name = "lpc17", .core = "cortex-m3" },
    .{ .name = "lpc55", .core = "cortex-m33" },
    .{ .name = "gd32f1", .core = "cortex-m3" },
    .{ .name = "gd32f3", .core = "cortex-m4" },
    .{ .name = "gd32f4", .core = "cortex-m4" },
    .{ .name = "mimxrt10", .core = "cortex-m7" },
};

/// The alias names, for a refusal's message.
pub const cpu_alias_help = "cortex-m4f, cortex-m7f, cortex-m33f, cortex-m55f, an SVD's CM0/CM0+/CM3/CM4/CM7/CM23/CM33/CM55, " ++
    "or a part: STM32F0/F1/F2/F3/F4/F7/G0/G4/H5/H7/L0/L1/L4/L5/U5/WB/WB0/WBA/WL/C0..., nRF51/nRF52/nRF53/nRF91..., RP2040, RP2350, " ++
    "(AT)SAMD21/SAMD51..., (AT)SAM3..., (M)K64F..., LM3S..., LPC11/LPC11U6/LPC11E6/LPC17/LPC55..., GD32F1/F3/F4..., MIMXRT10...";

/// The alias `name` is, or null (a core's own name, or one ladybug does
/// not know: left for the frontend to accept or refuse).
pub fn cpuAlias(name: []const u8) ?CpuAlias {
    var best: ?CpuAlias = null;
    for (cpu_aliases) |al| {
        const hit = if (al.exact) std.ascii.eqlIgnoreCase(name, al.name) else name.len >= al.name.len and std.ascii.eqlIgnoreCase(name[0..al.name.len], al.name);
        if (hit and (best == null or al.name.len > best.?.name.len)) best = al;
    }
    return best;
}

pub const MemRegion = struct {
    name: []const u8,
    kind: MemKind,
    base: u64,
    size: u64,
    /// Aliases only: the address the alias views.
    target: u64 = 0,
    /// RAM/ROM: the byte the region starts filled with (`"fill"`). Default
    /// 0x00 for RAM, 0xff (erased flash) for ROM.
    fill: ?u8 = null,
    /// ROM only: the peripheral (by name) guest stores are routed to -- a
    /// flash controller (`"writes"`). Without it, ROM stores are bus faults.
    writes: ?[]const u8 = null,
    /// RAM/ROM: a host file, relative to the machine file, loaded at the
    /// region's base before the image (`"file"`): a mask ROM the firmware
    /// calls into, such as the RP2040's (PLAN.md M31 RE-3).
    file: ?[]const u8 = null,
    /// The cores that see the region (`"cores": [0]`, bit n core n; all by
    /// default): per-CPU memory, which another region at the same addresses
    /// may give the other cores (the ESP32's ROMs and cache windows).
    cores: u8 = 0xff,
};

pub const Peripheral = struct {
    name: []const u8,
    /// A plugin name (matched against loaded plugins and searched for), or a
    /// path to a shared object, relative to the machine file.
    plugin: []const u8,
    /// Which of the plugin's peripheral models to instantiate.
    model: []const u8,
    base: u64,
    size: u64,
    /// Machine interrupt numbers for the device's lines 0, 1, ...: from
    /// `"irq": 5` (one line) or `"irqs": [5, 6]`.
    irqs: []const u32 = &.{},
    /// The "args" object, serialised back to JSON for the plugin.
    args_json: [:0]const u8,
    /// Lua plugins: the most memory the script's Lua state may use
    /// (`"memory_limit"`, e.g. "128M"). Null: the default (64 MiB).
    memory_limit: ?u64 = null,
    /// Host files the model may read and write by name (`"files"`,
    /// src/emu/io/hostio.zig). Empty: none.
    files: []const hostio.Spec = &.{},
    /// An Ethernet port (`"net"`, src/emu/io/netdev.zig). Null: none.
    net: ?netdev.Spec = null,
    /// A USB port for a device controller model (`"usb"`,
    /// src/emu/io/usbdev.zig). Null: none.
    usb: ?usbdev.Spec = null,
    /// A CAN port (`"can": {}`, src/emu/io/candev.zig): its frames come
    /// from a linked set's CAN link.
    can: bool = false,
    /// The cores that see the device (`"cores": [1]`, as a memory
    /// region's; all by default): a per-CPU peripheral, which another at
    /// the same address may give the other cores (mps3-an536's per-core
    /// UART; PLAN.md M33 FT-2).
    cores: u8 = 0xff,
};

pub const Machine = struct {
    arena: std.heap.ArenaAllocator,
    name: []const u8,
    arch: []const u8,
    cpu: []const u8,
    memory: []MemRegion,
    /// The region a flat `.bin` is loaded into. Null means the first ROM.
    flash: ?[]const u8,
    vector_table: u64,
    peripherals: []Peripheral,
    unmapped: UnmappedPolicy,
    /// Data-injection points (see `inject.zig`). Empty if the file has none.
    injections: []inject.Injection = &.{},
    /// Functions replaced by high-level handlers (`"hle"`, src/rehost/hle.zig).
    hle: []HleSpec = &.{},
    /// Interrupt controller shape, for architectures that have one. Null
    /// means the architecture's default.
    nvic_irqs: ?u32 = null,
    nvic_prio_bits: ?u32 = null,
    /// Treat the architecture's semihosting trap as a host call. Off unless
    /// the file says so.
    semihosting: bool = false,
    /// Map the Cortex-M bit-band alias windows (SRAM and peripheral). Null
    /// means the core's default: on for ARMv7-M, off for ARMv6-M.
    bitband: ?bool = null,
    /// SysTick implemented (optional on ARMv6-M). Default true.
    systick: bool = true,
    /// The FPU, overriding the core's default: "none", "fpv4-sp",
    /// "fpv5-sp", "fpv5-dp". Naming one also adds the FP registers to
    /// `--trace` lines.
    fpu: ?[]const u8 = null,
    /// A periodic interrupt trigger, or null.
    interrupts: ?Interrupts = null,
    /// ARMv8-M with the Security Extension: the SoC's IDAU (`"idau"`:
    /// "none" or "armsse", Arm's SSE-200/SSE-300 bit-28 rule), its NSCCFG
    /// (`"idau_nsc"`, 0-3), and the Non-secure vector table at reset
    /// (`"vector_table_ns"`, VTOR_NS).
    idau: Idau = .none,
    idau_nsc: u2 = 0,
    vector_table_ns: u64 = 0,
    /// A profile: the interrupt controller in the core (`{ "kind": "pl190",
    /// "base": ... }`, or `{ "kind": "gicv2", "base": <distributor>,
    /// "cpu_base": <CPU interface> }`, the CPU interface defaulting to
    /// base + 0x10000 as on QEMU's virt board, or `{ "kind": "gicv3",
    /// "base": <distributor>, "redist_base": <redistributor> }` (AArch64
    /// only; the redistributor defaulting to base + 0xa0000, QEMU's virt
    /// layout); a GICv2 may have `"msi_base"`, a GICv2m MSI frame there
    /// (QEMU's virt: 0x08020000, SPIs 80-143), and on a core with EL2
    /// `"hyp_base"` and `"vcpu_base"`, the virtualization extension's GICH
    /// and GICV (QEMU's virt,virtualization=on: 0x08030000, 0x08040000; the
    /// maintenance interrupt PPI 25; PLAN.md M25 EL-1); a GICv3 may have
    /// `"its_base"`, an ITS there and LPIs in every redistributor (QEMU's
    /// virt,gic-version=3: 0x08080000; PLAN.md M29 CV-1); a GICv3 may
    /// have `"irqs"`, its interrupt count (QEMU's num-irq; 288 without,
    /// mps3-an536's 128: PLAN.md M33 FT-2 stage 3); RISC-V: `{ "kind": "clint", "base": <ACLINT> }`, or `{
    /// "kind": "plic", "base": <PLIC>, "clint_base": <ACLINT> }` -- with a
    /// PLIC a peripheral's `"irq": n` is its source n), the boot convention ("bare"
    /// or "linux"), and whether the vectors start high (SCTLR.V at reset).
    /// With a GIC, a peripheral's `"irq": n` is SPI n (INTID 32 + n), as a
    /// device tree's `<0 n flags>` names it.
    interrupt_controller: ?InterruptController = null,
    boot: Boot = .bare,
    high_vectors: bool = false,
    /// A Linux boot ("boot": "linux"): the flattened device tree to hand
    /// the kernel (a .dtb, relative to the machine file), placed as QEMU
    /// places it -- RAM base + min(RAM / 2, 128 MiB) -- with the kernel
    /// image at RAM base + 0x10000.
    dtb: ?[]const u8 = null,
    /// RISC-V, a Linux boot: the firmware QEMU's -bios loads at the start of
    /// RAM (OpenSBI's fw_dynamic), relative to the machine file; the image
    /// is the kernel, placed at the next 4 MiB after it.
    bios: ?[]const u8 = null,
    /// RISC-V, a Linux boot: an initramfs (QEMU's -initrd), relative to the
    /// machine file, placed where riscv_load_initrd places it -- the kernel
    /// plus min(RAM / 2, 128 MiB) -- and named in the device tree's /chosen
    /// (linux,initrd-start/-end). The kernel unpacks it over its built-in
    /// one (PLAN.md M23 FZ-2: a fuzz target and its inittab).
    initrd: ?[]const u8 = null,
    /// RISC-V: virt's sifive_test device (poweroff, reboot), or null.
    test_device: ?u64 = null,
    /// HVC is answered by PSCI firmware (QEMU's virt board, `method =
    /// "hvc"` in its device tree) -- SMC, on a core with EL2 or EL3.
    psci: bool = false,
    /// AArch64: the highest exception level the core has ("exception_levels":
    /// 1, 2 with EL2 as QEMU's `virtualization=on`, 3 with EL3 as its
    /// `secure=on`), where reset starts.
    el_max: u2 = 1,
    /// How many cores ("cpus", PLAN.md M19): 1 to `max_cpus`, all of the
    /// frontend's kind, taking turns as QEMU's round-robin TCG does.
    cpus: u8 = 1,
    /// AArch32 A and R profile (refused elsewhere): QEMU's CPU index of the
    /// first core ("cpu_index"), where
    /// the board has others before it -- MPIDR's affinity (xlnx-zcu102's
    /// first RPU core is 4; PLAN.md M33 FT-2).
    cpu_index: u8 = 0,
    /// MIPS: time to the instruction, as QEMU's icount keeps it (`{
    /// "tick_ns": 512, "count_hz": 160000000, "boot_ticks": 61 }`: each
    /// instruction 512 ns, Count at 160 MHz, 61 instructions of boot stub
    /// before the entry). Without it, Count runs at half the instruction
    /// rate and time is per block. RISC-V: the same, with `count_hz` the
    /// ACLINT's mtime frequency (virt's is 10 MHz) and `boot_ticks` the
    /// reset ROM's 6 instructions.
    timebase: ?Timebase = null,
    /// How several cores take turns ("schedule": "qemu-rr-icount",
    /// "qemu-rr", "esp-fork", "esp-fork-kick-one", "single"; PLAN.md M31
    /// ST-3). Without it, `Schedule.default`: today's for the machine.
    schedule: Schedule = .single,
    /// MIPS Malta, a Linux boot: the kernel command line (argv[1] of the
    /// PROM environment QEMU's -append fills), and the environment's
    /// "rngseed" (64 hex digits; QEMU makes it from -seed).
    cmdline: []const u8 = "",
    rngseed: ?[]const u8 = null,
    /// x86: the register state to start from, as oracle_x86.py's `# entry
    /// state:` comment writes it (`key=value` words; arch/x86/cpu.zig's
    /// `parseEntry`). Without it, the reset vector in real mode.
    entry_state: ?[]const u8 = null,

    pub const Timebase = struct { tick_ns: u32, count_hz: u64, boot_ticks: u32 = 0 };

    pub const InterruptController = struct { kind: IcKind, base: u64, cpu_base: ?u64 = null, redist_base: ?u64 = null, clint_base: ?u64 = null, msi_base: ?u64 = null, hyp_base: ?u64 = null, vcpu_base: ?u64 = null, its_base: ?u64 = null, irqs: ?u32 = null };
    /// `microvm`: x86, QEMU's microvm board's interrupt controllers in
    /// the core -- the i8259 pair, the IOAPIC (0xfec00000) and the local
    /// APIC at `base` (0xfee00000) -- with a peripheral's `"irq": n` its
    /// ISA line n. `pc`: the same, plus QEMU's pc chipset in the core
    /// (arch/x86/pc.zig: the i440FX's and PIIX3's PCI configuration, PAM,
    /// the i8042, ports 0x61 and 0x92, IDE without drives) and fw_cfg with
    /// the pc's items, for SeaBIOS.
    pub const IcKind = enum { pl190, gicv2, gicv3, clint, plic, microvm, pc };
    pub const Boot = enum { bare, linux };

    pub const Idau = enum { none, armsse };

    pub fn deinit(self: *Machine) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Where a flat image goes: the named flash region, or the first ROM.
    /// Is this an ARMv6-M (Cortex-M0/M0+/M1) machine? `"arch": "armv6m"`, or
    /// an M-profile machine whose `"cpu"` is one of those cores.
    pub fn isV6m(self: *const Machine) bool {
        if (std.mem.eql(u8, self.arch, "armv6m")) return true;
        for (v6m_cpus) |c| {
            if (std.ascii.eqlIgnoreCase(self.cpu, c)) return true;
        }
        return false;
    }

    /// The MIPS architecture `"arch"` names, or null: "mips32r2" is
    /// big-endian (as the Malta and most router SoCs run), "mips32r2el"
    /// little-endian.
    pub fn mipsArch(self: *const Machine) ?MipsArch {
        if (std.mem.eql(u8, self.arch, "mips32r2")) return .mips32r2;
        if (std.mem.eql(u8, self.arch, "mips32r2el")) return .mips32r2el;
        return null;
    }

    pub const MipsArch = enum {
        mips32r2,
        mips32r2el,

        pub fn endian(self: MipsArch) std.builtin.Endian {
            return if (self == .mips32r2) .big else .little;
        }
    };

    /// Is the architecture RISC-V32 ("rv32imac": RV32IMAC with Zicsr and
    /// Zifencei, M/S/U and Sv32; PLAN.md M13; or "rv32gc", the same with F,
    /// D and the rest a "cpu" of rv32gc has, M24)?
    pub fn isRiscv(self: *const Machine) bool {
        return std.mem.eql(u8, self.arch, "rv32imac") or std.mem.eql(u8, self.arch, "rv32gc");
    }

    /// Is the architecture RISC-V64 ("rv64imac": RV64IMAC with Zicsr and
    /// Zifencei, M/S/U and Sv39/Sv48; PLAN.md M20; or "rv64gc", M24)?
    pub fn isRiscv64(self: *const Machine) bool {
        return std.mem.eql(u8, self.arch, "rv64imac") or std.mem.eql(u8, self.arch, "rv64gc");
    }

    /// Is the architecture x86 ("x86_64": qemu64, from real mode to long
    /// mode; PLAN.md M14)?
    pub fn isX86(self: *const Machine) bool {
        return std.mem.eql(u8, self.arch, "x86_64");
    }

    /// Is the architecture an M-profile ARM ladybug runs?
    pub fn isMProfile(self: *const Machine) bool {
        return self.mArch() != null;
    }

    /// The M-profile architecture `"arch"` names ("armv7m" covers the
    /// ARMv7E-M cores too), or null.
    pub fn mArch(self: *const Machine) ?MArch {
        const table = [_]struct { []const u8, MArch }{
            .{ "armv6m", .v6m },
            .{ "armv7m", .v7m },
            .{ "armv8m.base", .v8m_base },
            .{ "armv8m.main", .v8m_main },
            .{ "armv8.1m.main", .v81m_main },
        };
        for (table) |e| if (std.mem.eql(u8, self.arch, e[0])) return e[1];
        return null;
    }

    pub const MArch = enum {
        v6m,
        v7m,
        v8m_base,
        v8m_main,
        v81m_main,

        /// The core a machine file with this arch and no `"cpu"` gets.
        pub fn defaultCpu(self: MArch) []const u8 {
            return switch (self) {
                .v6m => "cortex-m0",
                .v7m => "cortex-m3",
                .v8m_base => "cortex-m23",
                .v8m_main => "cortex-m33",
                .v81m_main => "cortex-m55",
            };
        }
    };

    /// The A-profile architecture `"arch"` names, or null.
    pub fn aArch(self: *const Machine) ?AArch {
        const table = [_]struct { []const u8, AArch }{
            .{ "armv4t", .v4t },
            .{ "armv5te", .v5te },
            .{ "armv7a", .v7a },
            .{ "armv8a", .v8a },
        };
        for (table) |e| if (std.mem.eql(u8, self.arch, e[0])) return e[1];
        return null;
    }

    pub const AArch = enum {
        v4t,
        v5te,
        v7a,
        /// ARMv8-A in AArch64 state.
        v8a,

        pub fn defaultCpu(self: AArch) []const u8 {
            return switch (self) {
                .v4t => "arm7tdmi",
                .v5te => "arm926",
                .v7a => "cortex-a15",
                .v8a => "cortex-a53",
            };
        }
    };

    /// Map the bit-band windows? The file's `"bitband"`, else on for
    /// ARMv7-M only (ARMv6-M and ARMv8-M have none).
    pub fn hasBitband(self: *const Machine) bool {
        return self.bitband orelse (self.mArch() == .v7m and !self.isV6m());
    }

    pub fn flashRegion(self: Machine) ?MemRegion {
        for (self.memory) |r| {
            if (self.flash) |name| {
                if (std.mem.eql(u8, r.name, name)) return r;
            } else if (r.kind == .rom) return r;
        }
        return null;
    }
};

pub const Error = error{
    /// Not JSON at all.
    SyntaxError,
    /// A required field is absent.
    MissingField,
    /// A field is there but the wrong type or an unparseable value.
    BadValue,
    /// "flash" names a region the file does not have.
    UnknownRegion,
    /// A top-level key the parser does not recognise -- most likely a typo,
    /// which would otherwise silently fall back to a default.
    UnknownKey,
} || Allocator.Error;

/// Where a parse failed, for the message the user sees.
pub const Diagnostic = struct {
    /// Which field, e.g. `peripherals[1].base`.
    field: [96]u8 = undefined,
    field_len: usize = 0,

    pub fn fieldName(self: *const Diagnostic) []const u8 {
        return self.field[0..self.field_len];
    }

    fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        // A field name too long for the buffer is cut short, never padded
        // with whatever the buffer held before.
        var w = std.Io.Writer.fixed(&self.field);
        w.print(fmt, args) catch {};
        self.field_len = w.buffered().len;
    }
};

/// The deepest a machine file (and so a peripheral's args) may nest.
pub const MAX_NESTING = 64;

/// How deep the JSON text nests `[`/`{`, outside strings. Iterative, so it
/// is safe on hostile input.
fn nestingDepth(text: []const u8) usize {
    var depth: usize = 0;
    var deepest: usize = 0;
    var in_str = false;
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        const ch = text[i];
        if (in_str) {
            if (ch == '\\') i += 1 else if (ch == '"') in_str = false;
            continue;
        }
        switch (ch) {
            '"' => in_str = true,
            '[', '{' => {
                depth += 1;
                deepest = @max(deepest, depth);
            },
            ']', '}' => depth -|= 1,
            else => {},
        }
    }
    return deepest;
}

pub fn parse(gpa: Allocator, text: []const u8, diag: *Diagnostic) Error!Machine {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    // Refuse absurd nesting before anything recursive (parsing, or
    // re-serialising a peripheral's args) sees it.
    if (nestingDepth(text) > MAX_NESTING) {
        diag.set("(document): JSON nested more than {d} deep", .{MAX_NESTING});
        return Error.BadValue;
    }
    const root = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            diag.set("(document)", .{});
            return Error.SyntaxError;
        },
    };
    const obj = asObject(root) orelse {
        diag.set("(document)", .{});
        return Error.BadValue;
    };

    // Reject an unknown top-level key rather than ignoring it: a typo like
    // "unmaped" would otherwise silently leave the default in place.
    const known = [_][]const u8{
        "name",                 "description",      "arch",         "cpu",            "memory",
        "flash",                "vector_table",     "peripherals",  "injections",     "unmapped",
        "semihosting",          "bitband",          "nvic_irqs",    "nvic_prio_bits", "interrupts",
        "systick",              "fpu",              "idau",         "idau_nsc",       "vector_table_ns",
        "interrupt_controller", "boot",             "high_vectors", "dtb",            "psci",
        "bios",                 "test_device",      "timebase",     "cmdline",        "rngseed",
        "entry_state",          "exception_levels", "cpus",         "initrd",         "hle",
        "schedule",             "cpu_index",
    };
    var kit = obj.iterator();
    while (kit.next()) |entry| {
        var ok = false;
        for (known) |k| {
            if (std.mem.eql(u8, entry.key_ptr.*, k)) ok = true;
        }
        if (!ok) {
            diag.set("{s}", .{entry.key_ptr.*});
            return Error.UnknownKey;
        }
    }

    var m = Machine{
        .arena = undefined,
        .name = try optString(obj, "name", diag) orelse "unnamed",
        .arch = try reqString(obj, "arch", diag),
        .cpu = try optString(obj, "cpu", diag) orelse "",
        .memory = &.{},
        .flash = try optString(obj, "flash", diag),
        .vector_table = try optNumber(obj, "vector_table", diag) orelse 0,
        .peripherals = &.{},
        .unmapped = .log,
    };

    if (try optNumber(obj, "nvic_irqs", diag)) |v| m.nvic_irqs = std.math.cast(u32, v) orelse {
        diag.set("nvic_irqs", .{});
        return Error.BadValue;
    };
    if (try optNumber(obj, "nvic_prio_bits", diag)) |v| {
        if (v == 0 or v > 8) {
            diag.set("nvic_prio_bits", .{});
            return Error.BadValue;
        }
        m.nvic_prio_bits = @intCast(v);
    }

    if (obj.get("semihosting")) |v| m.semihosting = switch (v) {
        .bool => |b| b,
        else => {
            diag.set("semihosting", .{});
            return Error.BadValue;
        },
    };
    if (obj.get("bitband")) |v| m.bitband = switch (v) {
        .bool => |b| b,
        else => {
            diag.set("bitband", .{});
            return Error.BadValue;
        },
    };
    m.fpu = try optString(obj, "fpu", diag);
    // A core named another way (`cortex-m4f`, `STM32F407`): the core.
    if (m.isMProfile()) if (cpuAlias(m.cpu)) |al| {
        m.cpu = al.core;
        if (al.fpu_none and m.fpu == null) m.fpu = "none";
    };
    if (obj.get("systick")) |v| m.systick = switch (v) {
        .bool => |b| b,
        else => {
            diag.set("systick", .{});
            return Error.BadValue;
        },
    };
    if (obj.get("interrupts")) |v| m.interrupts = try parseInterrupts(a, v, diag);
    if (try optString(obj, "idau", diag)) |v| m.idau = std.meta.stringToEnum(Machine.Idau, v) orelse {
        diag.set("idau", .{});
        return Error.BadValue;
    };
    if (try optNumber(obj, "idau_nsc", diag)) |v| m.idau_nsc = std.math.cast(u2, v) orelse {
        diag.set("idau_nsc", .{});
        return Error.BadValue;
    };
    m.vector_table_ns = try optNumber(obj, "vector_table_ns", diag) orelse 0;
    if (obj.get("interrupt_controller")) |v| {
        const o = switch (v) {
            .object => |o| o,
            else => {
                diag.set("interrupt_controller", .{});
                return Error.BadValue;
            },
        };
        const kind = try reqString(o, "kind", diag);
        m.interrupt_controller = .{
            .kind = std.meta.stringToEnum(Machine.IcKind, kind) orelse {
                diag.set("interrupt_controller.kind", .{});
                return Error.BadValue;
            },
            .base = try optNumber(o, "base", diag) orelse {
                diag.set("interrupt_controller.base", .{});
                return Error.BadValue;
            },
            .cpu_base = try optNumber(o, "cpu_base", diag),
            .redist_base = try optNumber(o, "redist_base", diag),
            .clint_base = try optNumber(o, "clint_base", diag),
            .msi_base = try optNumber(o, "msi_base", diag),
            .hyp_base = try optNumber(o, "hyp_base", diag),
            .vcpu_base = try optNumber(o, "vcpu_base", diag),
            .its_base = try optNumber(o, "its_base", diag),
        };
        // A GICv3's interrupts, SGIs and PPIs included (QEMU's `num-irq`): a
        // multiple of 32, 64 to 288; 288 (QEMU's virt board's) without.
        if (try optNumber(o, "irqs", diag)) |n| {
            if (n < 64 or n > 288 or n % 32 != 0 or m.interrupt_controller.?.kind != .gicv3) {
                diag.set("interrupt_controller.irqs (a GICv3's: a multiple of 32, 64 to 288)", .{});
                return Error.BadValue;
            }
            m.interrupt_controller.?.irqs = @intCast(n);
        }
    }
    if (try optString(obj, "boot", diag)) |v| m.boot = std.meta.stringToEnum(Machine.Boot, v) orelse {
        diag.set("boot", .{});
        return Error.BadValue;
    };
    m.dtb = try optString(obj, "dtb", diag);
    m.bios = try optString(obj, "bios", diag);
    m.initrd = try optString(obj, "initrd", diag);
    m.test_device = try optNumber(obj, "test_device", diag);
    if (obj.get("psci")) |v| m.psci = switch (v) {
        .bool => |b| b,
        else => {
            diag.set("psci", .{});
            return Error.BadValue;
        },
    };
    if (try optNumber(obj, "cpus", diag)) |n| {
        if (n < 1 or n > max_cpus) {
            diag.set("cpus", .{});
            return Error.BadValue;
        }
        m.cpus = @intCast(n);
    }
    if (try optNumber(obj, "cpu_index", diag)) |n| {
        // Only the AArch32 frontend puts it in MPIDR: elsewhere it would be
        // a key that is read and does nothing.
        const a32 = if (m.aArch()) |aa| aa != .v8a else false;
        if (!a32) {
            diag.set("cpu_index (the AArch32 A and R profiles' alone: armv4t, armv5te, armv7a)", .{});
            return Error.BadValue;
        }
        if (n > 255) {
            diag.set("cpu_index", .{});
            return Error.BadValue;
        }
        m.cpu_index = @intCast(n);
    }
    if (try optNumber(obj, "exception_levels", diag)) |n| {
        if (n < 1 or n > 3) {
            diag.set("exception_levels", .{});
            return Error.BadValue;
        }
        m.el_max = @intCast(n);
    }
    if (obj.get("timebase")) |v| {
        const o = switch (v) {
            .object => |o| o,
            else => {
                diag.set("timebase", .{});
                return Error.BadValue;
            },
        };
        const tick = try optNumber(o, "tick_ns", diag) orelse 0;
        const hz = try optNumber(o, "count_hz", diag) orelse 0;
        if (tick == 0 or tick > 1 << 20 or hz == 0 or hz > 1 << 40) {
            diag.set("timebase", .{});
            return Error.BadValue;
        }
        m.timebase = .{
            .tick_ns = @intCast(tick),
            .count_hz = hz,
            .boot_ticks = std.math.cast(u32, try optNumber(o, "boot_ticks", diag) orelse 0) orelse {
                diag.set("timebase.boot_ticks", .{});
                return Error.BadValue;
            },
        };
    }
    if (try optString(obj, "schedule", diag)) |v| {
        m.schedule = Schedule.parse(v) orelse {
            diag.set("schedule (one of qemu-rr-icount, qemu-rr, esp-fork, esp-fork-kick-one, single, threads)", .{});
            return Error.BadValue;
        };
        if (m.schedule.refusal(m.cpus, m.timebase != null)) |why| {
            diag.set("schedule: {s}", .{why});
            return Error.BadValue;
        }
    } else m.schedule = Schedule.default(m.cpus, m.arch, m.cpu, m.timebase != null);
    m.cmdline = try optString(obj, "cmdline", diag) orelse "";
    m.rngseed = try optString(obj, "rngseed", diag);
    m.entry_state = try optString(obj, "entry_state", diag);
    if (obj.get("high_vectors")) |v| m.high_vectors = switch (v) {
        .bool => |b| b,
        else => {
            diag.set("high_vectors", .{});
            return Error.BadValue;
        },
    };

    if (try optString(obj, "unmapped", diag)) |p| {
        m.unmapped = UnmappedPolicy.parse(p) orelse {
            diag.set("unmapped", .{});
            return Error.BadValue;
        };
    }

    const mem = try reqArray(obj, "memory", diag);
    const regions = try a.alloc(MemRegion, mem.len);
    for (mem, 0..) |item, i| {
        const r = asObject(item) orelse {
            diag.set("memory[{d}]", .{i});
            return Error.BadValue;
        };
        const kind_s = try reqStringAt(r, "kind", "memory", i, diag);
        regions[i] = .{
            .name = try reqStringAt(r, "name", "memory", i, diag),
            .kind = std.meta.stringToEnum(MemKind, kind_s) orelse {
                diag.set("memory[{d}].kind", .{i});
                return Error.BadValue;
            },
            .base = try reqNumberAt(r, "base", "memory", i, diag),
            .size = try reqNumberAt(r, "size", "memory", i, diag),
        };
        if (regions[i].kind == .alias) regions[i].target = try reqNumberAt(r, "target", "memory", i, diag);
        if (try optNumber(r, "fill", diag)) |f| {
            if (f > 0xff or regions[i].kind == .alias) {
                diag.set("memory[{d}].fill", .{i});
                return Error.BadValue;
            }
            regions[i].fill = @intCast(f);
        }
        if (r.get("cores")) |cv| regions[i].cores = try coresMask(cv, "memory", i, diag);
        if (try optString(r, "writes", diag)) |w| {
            if (regions[i].kind != .rom) {
                diag.set("memory[{d}].writes (only a rom region has a flash controller)", .{i});
                return Error.BadValue;
            }
            regions[i].writes = w;
        }
        if (try optString(r, "file", diag)) |f| {
            if (regions[i].kind == .alias) {
                diag.set("memory[{d}].file (only a ram or rom region holds a file)", .{i});
                return Error.BadValue;
            }
            regions[i].file = f;
        }
    }
    m.memory = regions;

    if (m.flash) |name| {
        var found = false;
        for (regions) |r| found = found or std.mem.eql(u8, r.name, name);
        if (!found) {
            diag.set("flash", .{});
            return Error.UnknownRegion;
        }
    }

    const periphs: []const std.json.Value = if (obj.get("peripherals")) |v| switch (v) {
        .array => |arr| arr.items,
        else => {
            diag.set("peripherals", .{});
            return Error.BadValue;
        },
    } else &.{};
    const out = try a.alloc(Peripheral, periphs.len);
    for (periphs, 0..) |item, i| {
        const p = asObject(item) orelse {
            diag.set("peripherals[{d}]", .{i});
            return Error.BadValue;
        };
        const args_json: [:0]const u8 = if (p.get("args")) |args| blk: {
            const s = std.json.Stringify.valueAlloc(a, args, .{}) catch return error.OutOfMemory;
            break :blk try a.dupeZ(u8, s);
        } else "{}";
        var irqs: []u32 = &.{};
        if (p.get("irq")) |v| {
            irqs = try a.alloc(u32, 1);
            irqs[0] = std.math.cast(u32, try number(v) orelse 1 << 32) orelse {
                diag.set("peripherals[{d}].irq", .{i});
                return Error.BadValue;
            };
        } else if (p.get("irqs")) |v| {
            const list = switch (v) {
                .array => |arr| arr.items,
                else => {
                    diag.set("peripherals[{d}].irqs", .{i});
                    return Error.BadValue;
                },
            };
            irqs = try a.alloc(u32, list.len);
            for (list, 0..) |entry, k| {
                irqs[k] = std.math.cast(u32, try number(entry) orelse 1 << 32) orelse {
                    diag.set("peripherals[{d}].irqs[{d}]", .{ i, k });
                    return Error.BadValue;
                };
            }
        }
        out[i] = .{
            .name = try reqStringAt(p, "name", "peripherals", i, diag),
            .plugin = try reqStringAt(p, "plugin", "peripherals", i, diag),
            .model = try reqStringAt(p, "model", "peripherals", i, diag),
            .base = if (p.get("io")) |v| blk: {
                // x86 ports: `"io": PORT` in place of `"base"` maps the
                // device into the port window (space.io_base).
                const port = try number(v) orelse 1 << 16;
                if (port >= 1 << 16) {
                    diag.set("peripherals[{d}].io", .{i});
                    return Error.BadValue;
                }
                break :blk @import("../emu/space.zig").io_base + port;
            } else try reqNumberAt(p, "base", "peripherals", i, diag),
            .size = try reqNumberAt(p, "size", "peripherals", i, diag),
            .irqs = irqs,
            .args_json = args_json,
            .memory_limit = try optNumber(p, "memory_limit", diag),
        };
        if (p.get("cores")) |cv| out[i].cores = try coresMask(cv, "peripherals", i, diag);
        if (p.get("files")) |fv| {
            var why: []const u8 = "";
            out[i].files = hostio.parseSpecs(a, fv, &why) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    diag.set("peripherals[{d}].files.{s}", .{ i, why });
                    return Error.BadValue;
                },
            };
        }
        if (p.get("net")) |nv| {
            var why: []const u8 = "";
            out[i].net = netdev.parseSpec(nv, &why) catch {
                diag.set("peripherals[{d}].net.{s}", .{ i, why });
                return Error.BadValue;
            };
        }
        if (p.get("can")) |cv| {
            var why: []const u8 = "";
            candev.parseSpec(cv, &why) catch {
                diag.set("peripherals[{d}].{s}", .{ i, why });
                return Error.BadValue;
            };
            out[i].can = true;
        }
        if (p.get("usb")) |uv| {
            var why: []const u8 = "";
            out[i].usb = usbdev.parseSpec(uv, &why) catch {
                diag.set("peripherals[{d}].usb.{s}", .{ i, why });
                return Error.BadValue;
            };
        }
    }
    m.peripherals = out;
    m.injections = try parseInjections(a, obj, diag);
    m.hle = try parseHle(a, obj, diag);

    m.arena = arena;
    return m;
}

fn parseSource(v: std.json.Value) Error!inject.Source {
    switch (v) {
        .integer => |n| return .{ .fixed = std.math.cast(u64, n) orelse return Error.BadValue },
        .string => |sv| {
            if (std.mem.eql(u8, sv, "input8")) return .{ .input = 1 };
            if (std.mem.eql(u8, sv, "input16")) return .{ .input = 2 };
            if (std.mem.eql(u8, sv, "input32")) return .{ .input = 4 };
            if (std.mem.eql(u8, sv, "input64")) return .{ .input = 8 };
            if (std.mem.eql(u8, sv, "written")) return .written;
            if (std.mem.eql(u8, sv, "input_remaining")) return .input_remaining;
            return .{ .fixed = parseNumber(sv) orelse return Error.BadValue };
        },
        else => return Error.BadValue,
    }
}

fn parseInterrupts(a: Allocator, v: std.json.Value, diag: *Diagnostic) Error!Interrupts {
    const o = asObject(v) orelse {
        diag.set("interrupts", .{});
        return Error.BadValue;
    };
    var it = Interrupts{};
    if (o.get("mode")) |mv| {
        const mode = switch (mv) {
            .string => |str| str,
            else => {
                diag.set("interrupts.mode", .{});
                return Error.BadValue;
            },
        };
        if (std.mem.eql(u8, mode, "fuzzed")) {
            it.round_robin = false;
        } else if (std.mem.eql(u8, mode, "round-robin")) {
            it.round_robin = true;
        } else {
            diag.set("interrupts.mode", .{});
            return Error.BadValue;
        }
    }
    if (o.get("every")) |ev| it.every = try number(ev) orelse {
        diag.set("interrupts.every", .{});
        return Error.BadValue;
    };
    if (it.every == 0) {
        diag.set("interrupts.every", .{});
        return Error.BadValue;
    }
    if (o.get("irqs")) |iv| {
        const list = switch (iv) {
            .array => |arr| arr.items,
            else => {
                diag.set("interrupts.irqs", .{});
                return Error.BadValue;
            },
        };
        const out = try a.alloc(u32, list.len);
        for (list, 0..) |item, i| {
            const irq = try number(item) orelse {
                diag.set("interrupts.irqs[{d}]", .{i});
                return Error.BadValue;
            };
            // Bound the IRQ so 16 + irq cannot overflow; the CPU rejects one
            // above its implemented count at run time.
            if (irq >= 480) {
                diag.set("interrupts.irqs[{d}]", .{i});
                return Error.BadValue;
            }
            out[i] = 16 + @as(u32, @intCast(irq));
        }
        it.irqs = out;
    }
    return it;
}

fn parseHle(a: Allocator, obj: std.json.ObjectMap, diag: *Diagnostic) Error![]HleSpec {
    const arr = switch (obj.get("hle") orelse return &.{}) {
        .array => |arr| arr.items,
        else => {
            diag.set("hle", .{});
            return Error.BadValue;
        },
    };
    const out = try a.alloc(HleSpec, arr.len);
    for (arr, 0..) |item, i| {
        const o = asObject(item) orelse {
            diag.set("hle[{d}]", .{i});
            return Error.BadValue;
        };
        var it = o.iterator();
        while (it.next()) |kv| {
            const k = kv.key_ptr.*;
            if (!(std.mem.eql(u8, k, "library") or std.mem.eql(u8, k, "functions") or std.mem.eql(u8, k, "args") or std.mem.eql(u8, k, "symbols") or std.mem.eql(u8, k, "comment"))) {
                diag.set("hle[{d}].{s}", .{ i, k });
                return Error.UnknownKey;
            }
        }
        const lib = try reqStringAt(o, "library", "hle", i, diag);
        var fns: []const []const u8 = &.{};
        if (o.get("functions")) |fv| {
            const fa = switch (fv) {
                .array => |x| x.items,
                else => {
                    diag.set("hle[{d}].functions", .{i});
                    return Error.BadValue;
                },
            };
            const list = try a.alloc([]const u8, fa.len);
            for (fa, 0..) |f, k| list[k] = switch (f) {
                .string => |str| str,
                else => {
                    diag.set("hle[{d}].functions[{d}]", .{ i, k });
                    return Error.BadValue;
                },
            };
            fns = list;
        }
        const args_json: []const u8 = if (o.get("args")) |args| std.json.Stringify.valueAlloc(a, args, .{}) catch return error.OutOfMemory else "{}";
        out[i] = .{ .library = lib, .functions = fns, .args_json = args_json, .symbols = try optString(o, "symbols", diag) };
    }
    return out;
}

fn parseInjections(a: Allocator, obj: std.json.ObjectMap, diag: *Diagnostic) Error![]inject.Injection {
    const arr = switch (obj.get("injections") orelse return &.{}) {
        .array => |arr| arr.items,
        else => {
            diag.set("injections", .{});
            return Error.BadValue;
        },
    };
    const out = try a.alloc(inject.Injection, arr.len);
    for (arr, 0..) |item, i| {
        const o = asObject(item) orelse {
            diag.set("injections[{d}]", .{i});
            return Error.BadValue;
        };
        const pc = try number(o.get("pc") orelse {
            diag.set("injections[{d}].pc", .{i});
            return Error.MissingField;
        }) orelse {
            diag.set("injections[{d}].pc", .{i});
            return Error.BadValue;
        };

        var sets: []inject.SetReg = &.{};
        if (o.get("set")) |sv| {
            const list = switch (sv) {
                .array => |l| l.items,
                else => {
                    diag.set("injections[{d}].set", .{i});
                    return Error.BadValue;
                },
            };
            const sout = try a.alloc(inject.SetReg, list.len);
            for (list, 0..) |se, k| {
                const so = asObject(se) orelse return Error.BadValue;
                const reg = try number(so.get("reg") orelse return Error.MissingField) orelse return Error.BadValue;
                sout[k] = .{
                    .reg = std.math.cast(u8, reg) orelse return Error.BadValue,
                    .source = try parseSource(so.get("value") orelse return Error.MissingField),
                };
            }
            sets = sout;
        }

        var writes: []inject.WriteMem = &.{};
        if (o.get("write")) |wv| {
            const list = switch (wv) {
                .array => |l| l.items,
                else => {
                    diag.set("injections[{d}].write", .{i});
                    return Error.BadValue;
                },
            };
            const wout = try a.alloc(inject.WriteMem, list.len);
            for (list, 0..) |we, k| {
                const wo = asObject(we) orelse return Error.BadValue;
                const addr = try number(wo.get("addr") orelse return Error.MissingField) orelse return Error.BadValue;
                const len = try number(wo.get("len") orelse return Error.MissingField) orelse return Error.BadValue;
                const from = wo.get("from") orelse std.json.Value{ .string = "input" };
                var w = inject.WriteMem{ .addr = addr, .len = len, .from_input = false };
                switch (from) {
                    .string => |fs| {
                        if (std.mem.eql(u8, fs, "input")) {
                            w.from_input = true;
                        } else {
                            w.fill = @truncate(parseNumber(fs) orelse return Error.BadValue);
                        }
                    },
                    .integer => |n| w.fill = @truncate(std.math.cast(u64, n) orelse return Error.BadValue),
                    else => return Error.BadValue,
                }
                wout[k] = w;
            }
            writes = wout;
        }
        // Thumb addresses carry bit 0 set; the block pc has it clear.
        out[i] = .{ .pc = pc & ~@as(u64, 1), .sets = sets, .writes = writes };
    }
    return out;
}

fn asObject(v: std.json.Value) ?std.json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => null,
    };
}

/// A number from a JSON integer or a string: decimal, `0x` hex, or with a
/// `K`/`M`/`G` suffix. Null if it is neither.
fn number(v: std.json.Value) Error!?u64 {
    return switch (v) {
        .integer => |n| std.math.cast(u64, n),
        .string => |s| parseNumber(s),
        else => null,
    };
}

pub fn parseNumber(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    const mult: u64 = switch (s[s.len - 1]) {
        'k', 'K' => 1 << 10,
        'm', 'M' => 1 << 20,
        'g', 'G' => 1 << 30,
        else => 1,
    };
    const digits = if (mult == 1) s else s[0 .. s.len - 1];
    const n = std.fmt.parseInt(u64, digits, 0) catch return null;
    return std.math.mul(u64, n, mult) catch null;
}

fn reqString(obj: std.json.ObjectMap, key: []const u8, diag: *Diagnostic) Error![]const u8 {
    return try optString(obj, key, diag) orelse {
        diag.set("{s}", .{key});
        return Error.MissingField;
    };
}

fn optString(obj: std.json.ObjectMap, key: []const u8, diag: *Diagnostic) Error!?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => {
            diag.set("{s}", .{key});
            return Error.BadValue;
        },
    };
}

/// A `"cores"` list (`[0]`, `[1, 2]`) of a memory region or a peripheral
/// (`what`, entry `i`) as a mask, bit n core n.
fn coresMask(cv: std.json.Value, comptime what: []const u8, i: usize, diag: *Diagnostic) Error!u8 {
    const arr = switch (cv) {
        .array => |x| x.items,
        else => {
            diag.set(what ++ "[{d}].cores (a list of core numbers)", .{i});
            return Error.BadValue;
        },
    };
    var mask: u8 = 0;
    for (arr) |e| {
        const n: i64 = switch (e) {
            .integer => |x| x,
            else => -1,
        };
        if (n < 0 or n >= max_cpus) {
            diag.set(what ++ "[{d}].cores (core numbers 0 to {d})", .{ i, max_cpus - 1 });
            return Error.BadValue;
        }
        mask |= @as(u8, 1) << @intCast(n);
    }
    return mask;
}

fn optNumber(obj: std.json.ObjectMap, key: []const u8, diag: *Diagnostic) Error!?u64 {
    const v = obj.get(key) orelse return null;
    return try number(v) orelse {
        diag.set("{s}", .{key});
        return Error.BadValue;
    };
}

fn reqArray(obj: std.json.ObjectMap, key: []const u8, diag: *Diagnostic) Error![]const std.json.Value {
    const v = obj.get(key) orelse {
        diag.set("{s}", .{key});
        return Error.MissingField;
    };
    return switch (v) {
        .array => |arr| arr.items,
        else => {
            diag.set("{s}", .{key});
            return Error.BadValue;
        },
    };
}

fn reqStringAt(obj: std.json.ObjectMap, key: []const u8, list: []const u8, i: usize, diag: *Diagnostic) Error![]const u8 {
    const v = obj.get(key) orelse {
        diag.set("{s}[{d}].{s}", .{ list, i, key });
        return Error.MissingField;
    };
    return switch (v) {
        .string => |s| s,
        else => {
            diag.set("{s}[{d}].{s}", .{ list, i, key });
            return Error.BadValue;
        },
    };
}

fn reqNumberAt(obj: std.json.ObjectMap, key: []const u8, list: []const u8, i: usize, diag: *Diagnostic) Error!u64 {
    const v = obj.get(key) orelse {
        diag.set("{s}[{d}].{s}", .{ list, i, key });
        return Error.MissingField;
    };
    return try number(v) orelse {
        diag.set("{s}[{d}].{s}", .{ list, i, key });
        return Error.BadValue;
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const example =
    \\{
    \\  "name": "test-board",
    \\  "arch": "armv7m",
    \\  "cpu": "cortex-m3",
    \\  "memory": [
    \\    { "name": "flash", "kind": "rom", "base": "0x00000000", "size": "256K" },
    \\    { "name": "sram", "kind": "ram", "base": 536870912, "size": "0x10000" },
    \\    { "name": "boot", "kind": "alias", "base": "0x10000000", "size": "0x1000", "target": "0x0" }
    \\  ],
    \\  "flash": "flash",
    \\  "peripherals": [
    \\    { "name": "uart0", "plugin": "uart", "model": "pl011",
    \\      "base": "0x4000c000", "size": "0x1000", "irq": 5, "args": { "rx": "fuzz" } }
    \\  ],
    \\  "unmapped": "fuzz"
    \\}
;

test "a machine file parses into regions and peripherals" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator, example, &diag);
    defer m.deinit();

    try testing.expectEqualStrings("test-board", m.name);
    try testing.expectEqualStrings("armv7m", m.arch);
    try testing.expectEqual(3, m.memory.len);
    try testing.expectEqual(256 << 10, m.memory[0].size);
    try testing.expectEqual(0x2000_0000, m.memory[1].base);
    try testing.expectEqual(MemKind.alias, m.memory[2].kind);
    try testing.expectEqual(UnmappedPolicy.fuzz, m.unmapped);

    const p = m.peripherals[0];
    try testing.expectEqualStrings("pl011", p.model);
    try testing.expectEqual(0x4000_c000, p.base);
    try testing.expectEqualSlices(u32, &.{5}, p.irqs);
    try testing.expectEqualStrings("{\"rx\":\"fuzz\"}", p.args_json);

    try testing.expectEqualStrings("flash", m.flashRegion().?.name);
}

test "a ram or rom region may start as a file; an alias may not" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv6m", "memory": [
        \\    { "name": "bootrom", "kind": "rom", "base": 0, "size": "16K", "file": "bootrom.bin" },
        \\    { "name": "flash", "kind": "rom", "base": "0x10000000", "size": "2M" } ] }
    , &diag);
    defer m.deinit();
    try testing.expectEqualStrings("bootrom.bin", m.memory[0].file.?);
    try testing.expect(m.memory[1].file == null);
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv6m", "memory": [
        \\    { "name": "a", "kind": "alias", "base": 0, "size": "16K", "target": 0, "file": "x.bin" } ] }
    , &diag));
    try testing.expectEqualStrings("memory[0].file (only a ram or rom region holds a file)", diag.fieldName());
}

test "numbers accept hex, decimal and size suffixes" {
    try testing.expectEqual(0x4000_c000, parseNumber("0x4000c000").?);
    try testing.expectEqual(64, parseNumber("64").?);
    try testing.expectEqual(64 << 10, parseNumber("64K").?);
    try testing.expectEqual(1 << 20, parseNumber("1M").?);
    try testing.expect(parseNumber("") == null);
    try testing.expect(parseNumber("lots") == null);
}

test "a core named with its FPU, by an SVD or by the part is the core (M32 RE-4)" {
    const Case = struct { []const u8, []const u8, []const u8, ?[]const u8 };
    for ([_]Case{
        .{ "armv7m", "cortex-m4f", "cortex-m4", null },
        .{ "armv7m", "Cortex-M7F", "cortex-m7", null },
        .{ "armv7m", "STM32F407", "cortex-m4", null },
        .{ "armv7m", "stm32f407vgtx", "cortex-m4", null },
        .{ "armv7m", "nRF52840", "cortex-m4", null },
        .{ "armv7m", "nrf52810_xxaa", "cortex-m4", "none" },
        .{ "armv6m", "RP2040", "cortex-m0+", null },
        .{ "armv6m", "nRF51822", "cortex-m0", null },
        .{ "armv7m", "STM32H743", "cortex-m7", null },
        .{ "armv7m", "CM4", "cortex-m4", null },
        .{ "armv7m", "cortex-m4", "cortex-m4", null },
        // Not an alias: left as written, for the frontend to refuse.
        .{ "armv7m", "cortex-m85", "cortex-m85", null },
        .{ "armv7m", "cortex-m4fx", "cortex-m4fx", null },
    }) |c| {
        var diag = Diagnostic{};
        const text = try std.fmt.allocPrint(testing.allocator, "{{ \"arch\": \"{s}\", \"cpu\": \"{s}\", \"memory\": [] }}", .{ c[0], c[1] });
        defer testing.allocator.free(text);
        var m = try parse(testing.allocator, text, &diag);
        defer m.deinit();
        try testing.expectEqualStrings(c[2], m.cpu);
        if (c[3]) |f| try testing.expectEqualStrings(f, m.fpu.?) else try testing.expect(m.fpu == null);
    }
    // A file's own "fpu" stands; an A-profile machine's "cpu" is not looked up.
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7m", "cpu": "nRF52810", "fpu": "fpv4-sp", "memory": [] }
    , &diag);
    defer m.deinit();
    try testing.expectEqualStrings("fpv4-sp", m.fpu.?);
    var a = try parse(testing.allocator,
        \\{ "arch": "armv7a", "cpu": "cm4", "memory": [] }
    , &diag);
    defer a.deinit();
    try testing.expectEqualStrings("cm4", a.cpu);
}

test "a part whose family prefix names another core: STM32WB0x, STM32WBA, LPC11U6x/E6x (M33 FT-7)" {
    const Case = struct { []const u8, []const u8, bool };
    for ([_]Case{
        .{ "STM32WB55RG", "cortex-m4", false },
        .{ "STM32WB15CC", "cortex-m4", false },
        .{ "STM32WB05KZ", "cortex-m0+", false },
        .{ "stm32wb09ke", "cortex-m0+", false },
        .{ "STM32WBA52CG", "cortex-m33", false },
        .{ "LPC1114", "cortex-m0", false },
        .{ "LPC11U37", "cortex-m0", false },
        .{ "LPC11U68", "cortex-m0+", false },
        .{ "LPC11E68", "cortex-m0+", false },
        // The model library's sam3x and k64f families, and their parts.
        .{ "sam3x", "cortex-m3", false },
        .{ "ATSAM3X8E", "cortex-m3", false },
        .{ "k64f", "cortex-m4", false },
        .{ "MK64FN1M0VLL12", "cortex-m4", false },
    }) |c| {
        const al = cpuAlias(c[0]) orelse return error.TestExpectedAlias;
        try testing.expectEqualStrings(c[1], al.core);
        try testing.expectEqual(c[2], al.fpu_none);
    }
}

test "an unknown top-level key is an error, not a silent default" {
    var diag = Diagnostic{};
    try testing.expectError(Error.UnknownKey, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "unmaped": "fuzz" }
    , &diag));
    try testing.expectEqualStrings("unmaped", diag.fieldName());
}

test "\"hle\": libraries, their functions, args and a symbols ELF" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "hle": [ { "library": "stm32_hal", "functions": ["HAL_Delay", "0x08001234=putc"],
        \\             "args": { "insns_per_ms": 100 } },
        \\           { "library": "esp_idf", "symbols": "app.elf" } ] }
    , &diag);
    defer m.deinit();
    try testing.expectEqual(2, m.hle.len);
    try testing.expectEqualStrings("stm32_hal", m.hle[0].library);
    try testing.expectEqualStrings("0x08001234=putc", m.hle[0].functions[1]);
    try testing.expectEqualStrings("{\"insns_per_ms\":100}", m.hle[0].args_json);
    try testing.expectEqual(0, m.hle[1].functions.len);
    try testing.expectEqualStrings("app.elf", m.hle[1].symbols.?);
    try testing.expectError(Error.UnknownKey, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "hle": [ { "library": "x", "funcs": [] } ] }
    , &diag));
    try testing.expectEqualStrings("hle[0].funcs", diag.fieldName());
    try testing.expectError(Error.MissingField, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "hle": [ { "functions": [] } ] }
    , &diag));
}

test "errors name the field that is wrong" {
    var diag = Diagnostic{};
    try testing.expectError(Error.MissingField, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [ { "name": "flash", "kind": "rom", "base": 0 } ] }
    , &diag));
    try testing.expectEqualStrings("memory[0].size", diag.fieldName());

    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "unmapped": "explode" }
    , &diag));
    try testing.expectEqualStrings("unmapped", diag.fieldName());

    try testing.expectError(Error.UnknownRegion, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "flash": "nope" }
    , &diag));

    try testing.expectError(Error.SyntaxError, parse(testing.allocator, "{ not json", &diag));
}

test "every shipped machine file parses and has a flash region" {
    // Read at run time: `machines/` is outside the module, so it cannot be
    // embedded. `zig build test` runs from the build root.
    for ([_][]const u8{ "machines/cortex-m-generic.json", "machines/lm3s6965evb.json" }) |path| {
        const text = std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, .limited(1 << 20)) catch |e| {
            std.debug.print("\n    SKIPPED: cannot read {s} ({t}); not run from the build root?\n", .{ path, e });
            return error.SkipZigTest;
        };
        defer testing.allocator.free(text);

        var diag = Diagnostic{};
        var m = parse(testing.allocator, text, &diag) catch |e| {
            std.debug.print("\n{s}: {t} at {s}\n", .{ path, e, diag.fieldName() });
            return e;
        };
        defer m.deinit();
        try testing.expectEqualStrings("armv7m", m.arch);
        try testing.expect(m.flashRegion() != null);
        try testing.expect(m.peripherals.len > 0);
    }
}

test "an x86 device on a port, and the entry state" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "x86_64", "memory": [], "entry_state": "rip=fff0",
        \\  "peripherals": [ { "name": "u", "plugin": "p", "model": "m", "io": "0x3f8", "size": 8 } ] }
    , &diag);
    defer m.deinit();
    try testing.expect(m.isX86());
    try testing.expectEqual(@import("../emu/space.zig").io_base + 0x3f8, m.peripherals[0].base);
    try testing.expectEqualStrings("rip=fff0", m.entry_state.?);
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "x86_64", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "p", "model": "m", "io": "0x10000", "size": 8 } ] }
    , &diag));
}

test "a peripheral's \"cores\": the cores that see it, as a memory region's (PLAN.md M33 FT-2)" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7a", "cpus": 2, "memory": [],
        \\  "peripherals": [ { "name": "u0", "plugin": "p", "model": "m", "base": 0, "size": 4, "cores": [0] },
        \\                   { "name": "u1", "plugin": "p", "model": "m", "base": 0, "size": 4, "cores": [1] },
        \\                   { "name": "t", "plugin": "p", "model": "m", "base": 8, "size": 4 } ] }
    , &diag);
    defer m.deinit();
    try testing.expectEqual(@as(u8, 1), m.peripherals[0].cores);
    try testing.expectEqual(@as(u8, 2), m.peripherals[1].cores);
    try testing.expectEqual(@as(u8, 0xff), m.peripherals[2].cores);
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv7a", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "p", "model": "m", "base": 0, "size": 4, "cores": [8] } ] }
    , &diag));
    try testing.expectEqualStrings("peripherals[0].cores (core numbers 0 to 7)", diag.fieldName());
}

test "several interrupt lines map in order" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "t", "plugin": "p", "model": "m", "base": 0, "size": 4, "irqs": [3, "0x21"] } ] }
    , &diag);
    defer m.deinit();
    try testing.expectEqualSlices(u32, &.{ 3, 0x21 }, m.peripherals[0].irqs);
}

test "injections parse from the machine file" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "injections": [
        \\    { "pc": "0x8001234",
        \\      "set": [ { "reg": 0, "value": "input32" }, { "reg": 1, "value": "0x40" } ],
        \\      "write": [ { "addr": "0x20001000", "len": 64, "from": "input" },
        \\                 { "addr": "0x20002000", "len": 4, "from": "0xff" } ] } ] }
    , &diag);
    defer m.deinit();
    try testing.expectEqual(1, m.injections.len);
    const inj = m.injections[0];
    try testing.expectEqual(0x8001234, inj.pc);
    try testing.expectEqual(2, inj.sets.len);
    try testing.expectEqual(inject.Source{ .input = 4 }, inj.sets[0].source);
    try testing.expectEqual(inject.Source{ .fixed = 0x40 }, inj.sets[1].source);
    try testing.expectEqual(2, inj.writes.len);
    try testing.expect(inj.writes[0].from_input);
    try testing.expectEqual(64, inj.writes[0].len);
    try testing.expect(!inj.writes[1].from_input);
    try testing.expectEqual(0xff, inj.writes[1].fill);
}

test "an interrupts block parses into a trigger" {
    var diag = Diagnostic{};
    var m = try parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "interrupts": { "mode": "round-robin", "every": 500, "irqs": [0, 5] } }
    , &diag);
    defer m.deinit();
    const it = m.interrupts.?;
    try testing.expect(it.round_robin);
    try testing.expectEqual(500, it.every);
    try testing.expectEqualSlices(u32, &.{ 16, 21 }, it.irqs);
}

test "a bad interrupts config is rejected, not a panic" {
    var diag = Diagnostic{};
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "interrupts": { "every": 0 } }
    , &diag));
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [], "interrupts": { "irqs": [4294967295] } }
    , &diag));
}

test "a schedule is named, or the machine's default; one that does not fit is refused (PLAN.md M31 ST-3)" {
    var diag = Diagnostic{};
    var a = try parse(testing.allocator,
        \\{ "arch": "armv8a", "memory": [], "cpus": 2, "schedule": "qemu-rr" }
    , &diag);
    try testing.expectEqual(Schedule.qemu_rr, a.schedule);
    a.deinit();
    var b = try parse(testing.allocator,
        \\{ "arch": "xtensa", "cpu": "esp32s3", "memory": [], "cpus": 2,
        \\  "timebase": { "tick_ns": 8, "count_hz": 10000000 } }
    , &diag);
    try testing.expectEqual(Schedule.esp_fork, b.schedule);
    b.deinit();
    var c = try parse(testing.allocator,
        \\{ "arch": "armv7a", "memory": [] }
    , &diag);
    try testing.expectEqual(Schedule.single, c.schedule);
    c.deinit();
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv8a", "memory": [], "cpus": 2, "schedule": "qemu-rr-icount" }
    , &diag));
    try testing.expectEqualStrings("schedule: \"qemu-rr-icount\" needs a \"timebase\" (QEMU's -icount)", diag.fieldName());
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv8a", "memory": [], "schedule": "esp-fork" }
    , &diag));
    try testing.expectError(Error.BadValue, parse(testing.allocator,
        \\{ "arch": "armv8a", "memory": [], "cpus": 2, "schedule": "mttcg" }
    , &diag));
}

test "cpu_index is the AArch32 A and R profiles'; any other architecture refuses it (PLAN.md M33 FT-2)" {
    var diag: Diagnostic = .{};
    var a = try parse(testing.allocator,
        \\{ "arch": "armv7a", "cpu": "cortex-r5f", "memory": [], "cpu_index": 4 }
    , &diag);
    try testing.expectEqual(@as(u8, 4), a.cpu_index);
    a.deinit();
    for ([_][]const u8{
        \\{ "arch": "armv7m", "memory": [], "cpu_index": 1 }
        ,
        \\{ "arch": "armv8a", "memory": [], "cpu_index": 1 }
        ,
        \\{ "arch": "rv32imac", "memory": [], "cpu_index": 0 }
    }) |src| {
        try testing.expectError(Error.BadValue, parse(testing.allocator, src, &diag));
        try testing.expectEqualStrings("cpu_index (the AArch32 A and R profiles' alone: armv4t, armv5te, armv7a)", diag.fieldName());
    }
}

test "a GICv3's interrupt count: a multiple of 32, 64 to 288, a GICv3's alone (PLAN.md M33 FT-2 stage 3)" {
    var diag = Diagnostic{};
    var a = try parse(testing.allocator,
        \\{ "arch": "armv7a", "cpu": "cortex-r52", "memory": [],
        \\  "interrupt_controller": { "kind": "gicv3", "base": "0xf0000000", "redist_base": "0xf0100000", "irqs": 128 } }
    , &diag);
    try testing.expectEqual(@as(?u32, 128), a.interrupt_controller.?.irqs);
    a.deinit();
    for ([_][]const u8{
        \\{ "arch": "armv7a", "memory": [], "interrupt_controller": { "kind": "gicv3", "base": 0, "irqs": 100 } }
        ,
        \\{ "arch": "armv7a", "memory": [], "interrupt_controller": { "kind": "gicv3", "base": 0, "irqs": 320 } }
        ,
        \\{ "arch": "armv7a", "memory": [], "interrupt_controller": { "kind": "gicv3", "base": 0, "irqs": 32 } }
        ,
        \\{ "arch": "armv7a", "memory": [], "interrupt_controller": { "kind": "gicv2", "base": 0, "irqs": 128 } }
    }) |src| {
        try testing.expectError(Error.BadValue, parse(testing.allocator, src, &diag));
        try testing.expectEqualStrings("interrupt_controller.irqs (a GICv3's: a multiple of 32, 64 to 288)", diag.fieldName());
    }
}

test "hostile nesting is refused before it can overflow a stack" {
    var diag = Diagnostic{};
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, "{ \"arch\": \"armv7m\", \"memory\": [], \"peripherals\": [ { \"name\": \"x\", \"plugin\": \"p\", \"model\": \"m\", \"base\": 0, \"size\": 4, \"args\": ");
    for (0..200_000) |_| try buf.append(testing.allocator, '[');
    for (0..200_000) |_| try buf.append(testing.allocator, ']');
    try buf.appendSlice(testing.allocator, " } ] }");
    try testing.expectError(Error.BadValue, parse(testing.allocator, buf.items, &diag));
    // A string full of brackets is not nesting.
    var ok = try parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "x", "plugin": "p", "model": "m", "base": 0, "size": 4, "args": { "s": "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[" } } ] }
    , &diag);
    ok.deinit();
}
