# LADYBUG

A hypervisor for reverse engineering and security research, in Zig. Point it at
a blob of x86 code and watch what it does: trace every instruction, break on
addresses, watch memory, log every device access, and snapshot the whole
machine so you can rewind and try again.

Built directly on KVM, so the guest runs on the real CPU at native speed rather
than being interpreted. No BIOS, no firmware, no device tree — ladybug puts the
vCPU straight into the mode you asked for, drops your image in memory, and
starts executing at the first byte.

## Status: a working hypervisor with a debugger

The rewrite from Rust to Zig is through **M4**.

```
ladybug run blob.bin                        # 64-bit, loaded at 1 MiB
ladybug run --mode real boot.bin            # 16-bit, loaded at 0x7c00
ladybug run kernel.elf                      # ELF, at its physical addresses
ladybug run fw.bin --mmio 0xfebf0000:0x1000:ram:nic --mmio-trace
ladybug run blob.bin --trace-regs --max-steps 200
ladybug run blob.bin -b 0x100007            # stops and drops into the debugger
ladybug run blob.bin --snapshot after.snap  # ...and save the machine
ladybug snapshot after.snap                 # what is in one
ladybug info                                # what this host's KVM can do
```

Working: all three CPU modes, flat and ELF images, a 16550A serial port, a
debug console, an exit port, MMIO regions with per-region policies, port I/O
and MMIO tracing, instruction tracing with register deltas, software
breakpoints, hardware watchpoints, single-stepping, whole-machine snapshots,
and an interactive debugger.

Next and last on the plan: disassembly (M5). Until then a trace line shows the
bytes at RIP rather than one instruction's worth, and the debugger has no
`disas` command.

[`PLAN.md`](PLAN.md) has the staged plan and the KVM gotchas worth knowing
before touching this code.

**A caveat worth reading**: the tests that boot a real guest live in
`tests/guest.zig` and skip themselves where `/dev/kvm` is missing, which is the
case in the container this was written in. They are the only tests that prove
the KVM layer works. Run them on a machine with KVM before trusting it:

```
zig build test --summary all          # look for "skip" in the output
```

## Building

Needs **Zig 0.16.0**. Earlier versions will not compile this — the `main()`
signature alone changed in 0.16.

```
zig build              # build
zig build test         # run the tests
zig build run -- --help
```

If your package manager does not have 0.16 yet, the official toolchain is also
on PyPI:

```
pip install ziglang && python -m ziglang version
```

To run anything, once there is something to run, you will need `/dev/kvm`:

```
$ ls -l /dev/kvm
crw-rw---- 1 root kvm 10, 232 ... /dev/kvm
$ sudo usermod -aG kvm "$USER"    # then log back in
```

Inside a VM that means nested virtualisation enabled on the host.

The example guests need `gcc`, `ld` and `objcopy`:

```
make -C examples
```

## How the KVM layer works

`src/kvm/abi.zig` is hand-written `extern struct`s rather than a `@cImport` of
`linux/kvm.h`, so ladybug builds and cross-compiles with no libc and no kernel
headers installed.

The usual risk with that — a struct quietly drifting from what the kernel
expects — is covered by `src/kvm/abi_verify.zig`, which `@cImport`s the real
headers and asserts every size, field offset, ioctl number, exit reason and
capability constant agrees. `build.zig` enables it automatically wherever
`/usr/include/linux/kvm.h` exists, and libc is linked for that test and nothing
else. Force it either way:

```
zig build test -Dabi-check=true
```

Request numbers come from `std.os.linux.IOCTL.IOR`/`IOW`/`IOWR`, which fold
`@sizeOf` of the payload type in at comptime — so an ioctl number cannot drift
from its struct the way a hand-encoded size can.

## Talking to ladybug from inside a guest

A freestanding guest needs no driver to be useful here:

| Port | Effect |
|---|---|
| `0x3f8` | 16550A serial. Guest output goes to ladybug's stdout. |
| `0xe9` | Debug console: one byte in, one byte out. The cheapest `printf` there is. |
| `0xf4` | Write a byte to stop the machine with that status. |
| `0xf0` | Control port: 1 trace on, 2 off, 3 dump registers, 4 break in. Reads back `LBUG`. |

Writing 1 to the control port is how you skip past setup you do not care
about: run at full speed until the guest reaches the interesting part, then
trace only from there.

Anything else reads as `0xff`, the way an unpopulated ISA bus does, and is
counted and reported. MMIO is declared with `--mmio`; undeclared MMIO reads as
zero and is still logged, because all-ones at a device address tends to be
taken for a pointer and sends the guest somewhere confusing.

## The debugger

A `--break`, a `--watch` or `-i` brings it up:

```
  c                     continue
  s [n]                 step one (or n) instructions
  r                     registers
  x [addr] [len]        hexdump memory (default: at rip, 64 bytes)
  b <addr>              set a breakpoint
  db <addr>             delete a breakpoint
  bl                    list breakpoints
  set <addr> <hex>      write bytes into guest memory
  t [on|off]            toggle instruction tracing
  snap <file>           write a snapshot
  restore <file>        load a snapshot
  q                     quit
```

Addresses are linear; `rip` or `.` means the current instruction, and a blank
line repeats the last movement command.

## Snapshots

`snap` and `restore`, or `--snapshot` and `--restore`, capture registers and
all of guest RAM. Park a guest just after a packer has unwrapped itself and
come back to that point as often as you like — which is also the shape a
snapshot-and-restore fuzzing harness wants:

```zig
var snap = try vm.snapshot(gpa);
defer snap.deinit();

for (inputs) |input| {
    try vm.restore(snap);
    try vm.memory.write(0x200000, input);
    switch (try vm.run()) {
        .triple_fault => std.debug.print("crash on {x}\n", .{input}),
        else => |other| std.debug.print("{any}\n", .{other}),
    }
}
```

Breakpoints are lifted for the capture and re-planted afterwards, so a snapshot
file holds the guest's own code rather than ladybug's `int3` bytes.

## Examples

`examples/` holds three freestanding guests, kept from the Rust tree because
they are plain x86 assembly with no host-language ties:

| File | What it is |
|---|---|
| `hello64.S` | 64-bit guest: writes to the serial port, then exits |
| `boot16.S` | a 16-bit boot sector, loaded at `0x7c00` |
| `mmio64.S` | touches a device address, to exercise MMIO tracing |

They assemble with `make -C examples` and are what the M2 acceptance criteria
in `PLAN.md` are written against.

## Layout

```
build.zig                build, test and run steps
src/main.zig             CLI front end
src/cli.zig              argument parsing
src/root.zig             library root -- the binary is a thin shell over this
src/machine.zig          memory + vCPU + the exit loop
src/mem.zig              guest physical memory
src/arch/x86_64.zig      CPU modes, GDT, page tables
src/loader.zig           flat and ELF images
src/devices.zig          port I/O and MMIO buses
src/devices/serial.zig   16550A UART
src/devices/debug.zig    exit port, debug console, control port
src/snapshot.zig         whole-machine save and restore
src/debugger.zig         the interactive REPL
src/dump.zig             hexdumps
src/kvm.zig              the KVM layer
src/kvm/abi.zig          ABI: structs, ioctl numbers, exit reasons
src/kvm/abi_verify.zig   cross-check against linux/kvm.h
src/kvm/ioctl.zig        errno -> typed errors
src/kvm/system.zig       /dev/kvm
src/kvm/vm.zig           a VM: memory slots, vCPUs
src/kvm/vcpu.zig         a vCPU and its shared kvm_run page
tests/guest.zig          tests that boot a real guest
examples/                freestanding guest images
PLAN.md                  what gets built, in what order
```

Inspired by gamozolabs' work on snapshot fuzzing, and by how little of qemu you
actually need when the goal is to watch code rather than boot an OS.
