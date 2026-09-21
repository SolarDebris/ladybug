# LADYBUG

A hypervisor for reverse engineering and security research, in Zig. Point it at
a blob of x86 code and watch what it does: trace every instruction, break on
addresses, watch memory, log every device access, and snapshot the whole
machine so you can rewind and try again.

Built directly on KVM, so the guest runs on the real CPU at native speed rather
than being interpreted. No BIOS, no firmware, no device tree — ladybug puts the
vCPU straight into the mode you asked for, drops your image in memory, and
starts executing at the first byte.

## Status: early

The project was rewritten from Rust to Zig, and the rewrite is at the
foundation stage. What exists today:

- The KVM ABI for x86_64, verified against the kernel's own headers.
- A CLI skeleton. `run`, `info`, `disas` and `snapshot` parse and then tell you
  they are not built yet.

**It does not boot a guest yet.** [`PLAN.md`](PLAN.md) has the staged plan, the
acceptance criteria for each stage, and the KVM gotchas worth knowing before
touching this code. The previous Rust implementation, which did work, is in git
history at `2bfc2ef`.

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
build.zig            build, test and run steps
src/main.zig         CLI front end
src/root.zig         library root -- the binary is a thin shell over this
src/kvm/abi.zig      KVM ABI: structs, ioctl numbers, exit reasons
src/kvm/abi_verify.zig   cross-check against linux/kvm.h
examples/            freestanding guest images
PLAN.md              what gets built, in what order
```

Inspired by gamozolabs' work on snapshot fuzzing, and by how little of qemu you
actually need when the goal is to watch code rather than boot an OS.
