# The target's world: buses, files, networks

A firmware's peripherals talk to things off the chip: an EEPROM and a
sensor on I2C, a flash chip on SPI, a display, an Ethernet link (PLAN.md
M28 W4). ladybug models those as Lua, like every other device, and gives
the models two host services a machine file grants: **host files** and a
**packet port**. The sandbox of docs/plugins.md is unchanged -- a script
still names no path; it reaches only what the machine file named.

## Host files

```json
{ "name": "i2c1", "plugin": "stm32.lua", "model": "i2c", "base": "0x40005400", "size": "0x400",
  "files": { "eeprom": { "path": "eeprom.bin", "write": true, "size": "4K", "fill": "0xff" },
             "fb":     { "path": "oled.png", "write": true, "size": 0 },
             "image":  "fat.img" } }
```

Paths are relative to the machine file. Each file is read whole when the
machine is built (`size` pads it -- or creates a missing one -- with
`fill`); a missing file without `size` is a setup error. The model reads
and writes it by name:

| | |
|---|---|
| `dev:file_read(name [, off [, len]])` | bytes (to the end by default, clipped there) |
| `dev:file_size(name)` | its length |
| `dev:file_write(name, off, bytes)` | store, growing the file; only a `"write": true` file |
| `dev:file_set(name, bytes)` | replace the contents |
| `dev:file_flush([name])` | write changed files back now (they are at teardown anyway) |

A writable file is part of the device's snapshot, so a fuzzer's restore
puts an EEPROM back; a read-only file is not (a model keeps its changes to
one in `self`, as busdev.lua does).

## Bus devices

The library's bus controllers -- the STM32 I2C (`layout` v1 for
F1/F2/F4, v2 for F0/F3/F7/L4/G4/H7) and SPI (v1, v2 with the RX FIFO) in
`plugins/lib/stm32.lua` -- take devices in `args.devices`, from
`plugins/lib/busdev.lua`:

```json
"args": { "layout": "v2", "log": true, "devices": [
  { "type": "at24c",   "addr": "0x50", "size": 4096, "file": "eeprom" },
  { "type": "sensor",  "addr": "0x48", "width": 2, "regs": { "0x01": "0x60a0" },
    "seq": { "0x00": ["0x1900", "0x1910"] }, "ramp": { "0x02": { "from": 0, "step": 1, "every": 100000 } } },
  { "type": "ssd1306", "addr": "0x3c", "height": 64, "file": "fb" } ] }
```

```json
"args": { "layout": "v2", "devices": [
  { "type": "spinor", "cs": "PA4", "size": "4M", "jedec": "0xef4016", "file": "flash" },
  { "type": "ssd1306", "cs": "PB6", "dc": "PB7", "file": "fb" } ] }
```

| Device | Covers | Leaves out |
|---|---|---|
| `at24c` | 24C01..24C512: 1 or 2 address bytes (by size, or `addr_bytes`), the block bits in the device address for 24C04/08/16, page writes rolling over in the page and committed at STOP, sequential reads rolling over the array, `wp`; backed by a host file (write-back if writable) or erased memory | the write cycle's NACKs (ACK polling succeeds at once), the 24xx02E48's EUI-48 |
| `spinor` | a 25-series NOR flash (W25Q/MX25/M25P): JEDEC ID (9F), status 1/2 (05/35, WEL), WREN/WRDI, READ/FAST READ (03/0B, 4-byte 13/0C), page program (02/12, wrapping in the page, only clearing bits), sector/block/chip erase (20/52/D8/C7/60, 21/DC), power-down and release (B9/AB with the device ID), REMS (90), unique ID (4B), 4-byte mode (B7/E9), reset (66/99); backed by a host file -- a FAT or LittleFS image made on the host is "mounted" by being the flash | SFDP (reads 0xff), quad/dual I/O, OTP and security registers, protection bits (accepted, not enforced), timing (WIP never set) |
| `sensor` | a register map: `regs` initial values (`width` bytes each, `endian`), `seq` a list of values a register cycles through (advancing per read, holding the last), `ramp` a value following the machine clock; writes set a register; on I2C a register pointer of `reg_bytes`, on SPI the first byte with bit 7 for a read | anything not a register map |
| `ssd1306` | I2C control bytes (Co, D/C) or SPI with a D/C pin; horizontal, vertical and page addressing, column/page windows, display on/off, inverse, segment remap and COM scan direction; the frame written as a 1-bit PNG (or `"format": "pbm"`) to the file at each display update, upright as a mounted module shows it after the usual 0xa1/0xc8 | scrolling, contrast, the multiplex ratio and display offset (accepted, not rendered) |

A SPI device's `cs` is a pin of the library's GPIO model in the same
script (`PA4`: port A pin 4, selected while low); with none it is
selected while the SPI is enabled. `"log": true` on a controller writes
each transaction as a `hwtrace {...}` line on stderr -- the bus-level
records of docs/hw-trace.md, which `diff --ref hw:` compares against a
logic analyser's export.

tests/firmware/io/g474-bus.json is a complete board (an STM32G474 on the
library with all four devices), and firmware/build_io.sh builds a HAL
application that uses them: an EEPROM boot counter, a page write, the
sensor, a drawn frame, HELLO.TXT read through the flash's FAT volume and
a LittleFS formatted and mounted in its second MiB. Run twice, the
counters say 2: the files were written back.

## The packet port

```json
{ "name": "eth", "plugin": "lan9118.lua", "model": "lan9118", "base": "0x40200000", "size": "0x100", "irq": 13,
  "net": { "socket": "peer.sock", "pcap": "eth.pcap" } }
```

gives the model one Ethernet link: `dev:net_send(frame)`,
`dev:net_recv()` (the next frame, or nil) and `dev:net_pending()`. Where
received frames come from -- at most one of:

| Key | |
|---|---|
| `"pcap_in": FILE` | a pcap file's frames, in order; each available `gap` instructions after the last was taken (default 0), or with `"timestamps": true` at its timestamp in microseconds (one instruction per microsecond) |
| `"socket": PATH` | a Unix stream socket ladybug connects to, framed as QEMU's `-netdev stream`: a 4-byte big-endian length, then the frame. A test's scripted peer listens there (tests/firmware/io_check.py's answers ARP, pings and opens a TCP connection), or another emulator. When frames arrive is the host's: not reproducible |
| `"tap": IFNAME` | a Linux TAP interface. Needs CAP_NET_ADMIN, or a persistent tap you own (`ip tuntap add NAME mode tap user $USER`, once, as root); ladybug never changes the host's network configuration and says so when it cannot open one |
| `"fuzz": true` | the fuzz input: a 2-byte little-endian length, then that many bytes, per frame, once the run has an input; running out ends the run as for any input |

`"@NAME"` for the socket is Linux's abstract namespace (no file; QEMU's
`addr.abstract=on`), which avoids the 108-byte limit on a socket's path.

`"pcap": FILE` writes every frame both ways to a pcap file (Ethernet,
timestamped with the machine clock as microseconds) -- open it in
Wireshark. `"loopback": true` hands every transmitted frame back to the
receiver. A MAC model polls for frames with a host-poll timer
(`dev:host_poll`), as a UART polls the console. `emu --json` (and an MCP
run's result) has `net`: per port, its `backend` and the frames and bytes
each way.

## Ethernet MACs

| Model | Covers | Leaves out |
|---|---|---|
| `plugins/lib/lan9118.lua` (`lan9118`; QEMU's MPS2 boards at 0x40200000, IRQ 13) | QEMU's hw/net/lan9118.c register for register: the PIO data and status FIFOs, TX command A/B with offsets and padding, RX offset and end alignment with the CRC word, RX_DP_CTRL, the MAC CSRs through MAC_CSR_CMD, the PHY over MII (link up, autonegotiation done), the address filter, the EEPROM's MAC (`args.mac`), INT_STS/INT_EN/IRQ_CFG with the pin's polarity, PHY loopback, soft reset | as QEMU: FIFO level interrupts but RSFL/TSFF, the GP timer's ticks, 16-bit mode, flow control |
| `plugins/lib/stm32_eth.lua` (`eth`; STM32F2/F4/F7 at 0x40028000, IRQ 61) | the Synopsys MAC and DMA as ST's HAL_ETH drives them: enhanced (8-word) or normal descriptors, chained or ring, poll demands, a frame over several buffers, DMASR/DMAIER and the interrupt, MACFFR's filter, CRC stripping (CSTF/APCS), MDIO to a LAN8742A at `args.phy_addr` | checksum offload (CIC ignored), MMC counters, PTP, VLAN, flow control, timing |

Both take a received frame from the port one at a time, when the
firmware is ready for it (the LAN9118's status FIFO empty, a free DMA
descriptor), so a fuzz-fed port ends each run right after the firmware
has handled the input's last frame.

tests/firmware/io/an385-net.json and f407-net.json are complete boards;
firmware/build_io.sh builds lwIP 2.2.1 for both -- ARP and ICMP, a TCP
echo on port 7, a UDP command port 7777 with a planted stack overflow --
and tests/firmware/io_check.py's `net` part runs a scripted peer
(tests/firmware/io/netpeer.py: ARP, three pings, a TCP session, a UDP
ping) against each, and against the same image on `qemu-system-arm -M
mps2-an385 -netdev stream,...`; replays a pcap; and fuzzes frames from a
valid UDP seed until the overflow crashes it (`ladybug fuzz --start
pc=net_idle` with `"net": {"fuzz": true}`).
