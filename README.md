# LADYBUG

A hypervisor for reverse engineering and security research. Point it at a blob
of x86 code and watch what it does: trace every instruction, break on
addresses, watch memory, log every device access, and snapshot the whole
machine so you can rewind and try again.

It is built directly on KVM, so the guest runs on the real CPU at native speed
rather than being interpreted. There is no BIOS, no firmware and no device tree
to fight with -- ladybug puts the vCPU straight into the mode you asked for,
drops your image in memory, and starts executing at the first byte.

```
$ ladybug run --mode long examples/hello64.bin
ladybug: flat image, 64-bit, 64 MiB RAM, entry 0x100000
hello from a ladybug guest
<the register dump the example asks for through the control port>
ladybug: guest exited with status 0 after 29 exits (0 instructions, 29 pio, 0 mmio)
```

Progress messages and traces go to stderr, the guest's own output to stdout, so
`ladybug run ... > guest.log` keeps them apart.

## Status

Working: the KVM layer, all three CPU modes, flat and ELF loading, the device
model, tracing, software breakpoints, hardware watchpoints, single stepping,
the interactive debugger, and snapshots.

Not done yet: multiple vCPUs, an interrupt path a guest can actually use (the
in-kernel irqchip can be created with `--irqchip` but nothing raises an IRQ
line yet), symbols, and a gdb remote stub. See the roadmap at the end.

## Building

```
cargo build --release
```

Needs a Rust toolchain and a C compiler (capstone builds from source). To run
anything you also need `/dev/kvm`:

```
$ ls -l /dev/kvm
crw-rw---- 1 root kvm 10, 232 ... /dev/kvm
$ sudo usermod -aG kvm "$USER"    # then log back in
```

Inside a VM you need nested virtualisation enabled on the host. `ladybug info`
reports what the host's KVM can do, and `ladybug run` explains itself if
`/dev/kvm` is missing.

The example guests need `gcc`, `ld` and `objcopy`:

```
make -C examples
```

## Quick start

Run a flat 64-bit blob. ladybug loads it at 1 MiB, puts the CPU in long mode
with an identity-mapped address space, and jumps to the first byte:

```
ladybug run examples/hello64.bin
```

Run a boot sector in 16-bit real mode, loaded at 0x7c00 the way a BIOS would:

```
ladybug run --mode real examples/boot16.bin
```

Trace every instruction, with the registers that changed:

```
ladybug run --trace --trace-regs --max-steps 200 examples/hello64.bin
```

Break somewhere and poke around. A `--break` or `--watch` implies the
interactive debugger:

```
ladybug run --break 0x100007 examples/hello64.bin
```

Watch what a driver does to its device registers:

```
ladybug run examples/mmio64.bin --mmio 0xfebf0000:0x1000:ram:nic --mmio-trace
```

Disassemble without running anything (no KVM needed):

```
ladybug disas --bits 16 --base 0x7c00 -n 20 examples/boot16.bin
```

## How it works

ladybug is a normal Linux process that opens `/dev/kvm`, asks the kernel for a
VM and a vCPU, hands it a chunk of anonymous memory as guest RAM, and then sits
in a loop calling `KVM_RUN`. Every time the guest does something that cannot be
handled in hardware -- port I/O, a touch of an address that is not RAM, `hlt`,
a debug exception -- the ioctl returns and ladybug decides what to do.

The KVM ABI is transcribed by hand in `src/kvm/` rather than generated, so what
ladybug says to the kernel is visible in the source. Every structure has a size
assertion, because the ioctl request number encodes the size and a mismatch
would corrupt the call.

**Guest setup.** ladybug builds what the mode needs and nothing else:

| Mode | Segments | Paging | Default load address |
|------|----------|--------|----------------------|
| `real` | base = selector << 4, 64 KiB limits | off | `0x7c00` |
| `protected` | flat 32-bit, GDT at `0x500` | off | `0x100000` |
| `long` | flat 64-bit, GDT at `0x500` | 2 MiB pages, PML4 at `0x9000` | `0x100000` |

In long mode the identity map covers 4 GiB by default, which is deliberately
more than RAM: a mapped page over a hole produces an MMIO exit that ladybug can
answer and log, whereas an unmapped one produces a page fault the guest cannot
survive without an IDT. Move any of it with `--gdt-addr`, `--pt-base` and
`--identity-map`.

There is no IDT, so an unhandled exception becomes a triple fault, which comes
back as a clean `triple fault` stop with registers rather than disappearing
into a handler.

**Devices.** All of them are observable, and none of them are faithful -- the
point is to see the accesses, and to answer them with whatever you like.

| Port | Device |
|------|--------|
| `0x3f8` | 16550A UART. Guest output goes to stdout; `--stdin` forwards your keyboard to it. |
| `0xe9` | Byte-at-a-time debug console, the cheapest `printf` a freestanding guest can have. |
| `0xf4` | Debug exit, as in qemu's `isa-debug-exit`: a write stops the machine with that status. |
| `0xf0` | ladybug's control port (see below). |

Anything else reads as `0xff`, the way an unpopulated ISA bus does, and is
counted. MMIO is declared with `--mmio BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]`;
undeclared MMIO reads as zero.

**The control port.** A guest can drive the tracer from the inside by writing a
byte to port `0xf0`, which is useful for skipping past setup you do not care
about:

| Value | Effect |
|-------|--------|
| 1 | start instruction tracing |
| 2 | stop tracing |
| 3 | print the register file |
| 4 | stop and drop into the debugger |

Reading the port returns `LBUG`, so a guest can detect that it is running under
ladybug.

**Breakpoints.** `--break` plants an `int3` over the guest's byte and puts the
original back when it fires; resuming steps off the breakpoint and re-arms it.
`--watch` uses the CPU's four debug registers, so it can trap on writes and
reads as well as execution: `--watch 0x200000:w:4` stops the moment anything
writes that dword.

**Snapshots.** `--snapshot FILE` writes registers and all of RAM when the guest
stops; `--restore FILE` starts from one. The same thing is available inside the
debugger as `snap` and `restore`, which is how you park a guest just after a
packer has unwrapped itself and go back to that point as often as you like.

## Commands

```
ladybug run [OPTIONS] <IMAGE>      boot an image and run it
ladybug info                       what this host's KVM supports
ladybug disas [OPTIONS] <FILE>     disassemble a file without running it
ladybug snapshot <FILE>            describe a snapshot
```

Images are flat binaries, or ELF32/ELF64, which are placed at the physical
addresses in their program headers.

Useful `run` options:

```
-m, --memory <SIZE>       guest RAM: 64M, 1G, 0x4000000        [default: 64M]
    --mode <MODE>         real | protected | long              [default: long]
    --load <ADDR>         where to put a flat image
    --entry <ADDR>        start here instead of the entry point
-t, --trace               print every instruction
    --trace-regs          ...and the registers that changed
    --max-steps <N>       stop after N instructions
-b, --break <ADDR>        software breakpoint; may be repeated
-w, --watch <SPEC>        hardware watchpoint: ADDR[:x|w|rw[:LEN]]
    --mmio <SPEC>         BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]
    --mmio-trace          log every MMIO access
    --pio-trace           log every port I/O access
-i, --interactive         break before the first instruction
    --stdin               forward stdin to the guest's serial port
    --serial-capture <F>  save the guest's console output
    --snapshot <FILE>     snapshot when the guest stops
    --restore <FILE>      start from a snapshot
```

## The debugger

`-i`, `--break` or `--watch` drops you here when the guest stops:

```
  c                     continue
  s [n]                 step one (or n) instructions
  r                     registers
  x [addr] [len]        hexdump memory (default: at rip, 64 bytes)
  d [addr] [count]      disassemble (default: at rip, 8 instructions)
  b <addr>              set a breakpoint
  db <addr>             delete a breakpoint
  bl                    list breakpoints
  set <addr> <hex>      write bytes into guest memory
  t [on|off]            toggle instruction tracing
  snap <file>           write a snapshot
  restore <file>        load a snapshot
  q                     quit
```

Addresses are linear; `rip` or `.` means the current instruction. An empty line
repeats the last command.

## Using it as a library

The binary is a thin shell over the crate, and the crate is meant to be used
directly -- for a fuzzing harness, say, where you snapshot once and restore for
every input:

```rust
use ladybug::loader;
use ladybug::machine::{Config, Machine, StopReason};

let mut vm = Machine::new(Config::default())?;
vm.load(&loader::flat_image(&code, 0x100000))?;

vm.step()?;
let checkpoint = vm.snapshot()?;

for input in inputs {
    vm.restore(&checkpoint)?;
    vm.memory().write(0x200000, input)?;
    match vm.run()? {
        StopReason::TripleFault => println!("crash on {input:?}"),
        other => println!("{other}"),
    }
}
```

## Tests

```
cargo test
```

Most of the suite runs anywhere: the ioctl encoding, the ABI struct sizes, page
table construction, GDT layout, DR7 encoding, the ELF loader, the device model,
the snapshot format and the command parsers.

`tests/guest.rs` is the part that proves the whole thing works -- it boots real
guests in all three modes and checks breakpoints, watchpoints, stepping, MMIO,
snapshots and triple faults. Those tests **skip themselves when `/dev/kvm` is
missing**, so a green run in a container without nested virtualisation does not
mean they passed. Check for the skip messages:

```
cargo test --test guest -- --nocapture
```

## Roadmap

- Multiple vCPUs, and a guest-usable interrupt path on top of the in-kernel
  irqchip.
- Symbols: resolve addresses through an ELF symbol table in traces and the
  debugger.
- A gdb remote stub, so gdb and IDA/Ghidra/Binary Ninja can drive the guest.
- Scripting, so a trace can be filtered and reacted to without rebuilding.
- The process-level ptrace debugger the project started as, for native targets
  where a whole VM is more than you need. The original outline is in
  `sketches/`.

Inspired by gamozolabs' work on snapshot fuzzing and by how little of qemu you
actually need when the goal is to watch code rather than boot an OS.
