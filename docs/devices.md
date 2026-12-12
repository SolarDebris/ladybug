# The target's world: buses, files, networks

A firmware's peripherals talk to things off the chip: an EEPROM and a
sensor on I2C, a flash chip on SPI, a display, an Ethernet link, a USB
host (PLAN.md M28 W4). ladybug models those as Lua, like every other
device, and gives the models three host services a machine file grants:
**host files**, a **packet port** and a **USB port**. The sandbox of docs/plugins.md is unchanged -- a script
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
selected while the SPI is enabled.

The same devices hang off the other library controllers (PLAN.md M29
CV-2), each a transfer done at once when the firmware starts it:

| Controller | Covers | Leaves out |
|---|---|---|
| nRF52 TWIM (`plugins/lib/nrf.lua`, `twim`) | EasyDMA STARTTX/STARTRX (a repeated start between them), LASTTX/LASTRX and the shortcuts nrfx uses, STOP/STOPPED, SUSPEND, ANACK/DNACK in ERRORSRC with ERROR, the AMOUNT registers, the interrupt -- as nrfx 3.4's driver uses it, blocking or by its event handler | list mode, timing, the frequency |
| nRF52 SPIM (`nrf.lua`, `spim`) | EasyDMA full duplex (ORC past the TX buffer), ENDTX/ENDRX/END, the interrupt; a device's `cs` is a pin (`P0.25`) of `nrf.lua`'s `gpio` model in the same machine, or with none the transfer; with `"spim3": true` SPIM3's hardware chip select (PSEL.CSN, CSNPOL, IFTIMING, PSELDCX/DCXCNT read back), driving its pin over the gpio's OUT from START to END | the CSN and RXDELAY timing, the D/C pin, list mode, END_START |
| ESP32-C3/S3 I2C (`plugins/lib/esp_bus.lua`, `i2c`) | the command list (RSTART, WRITE, READ, STOP, END) run on TRANS_START, the FIFOs through DATA, TRANS_COMPLETE/END_DETECT/NACK and the interrupt, SR's counts and BUS_BUSY -- as ESP-IDF's i2c_master drives it; slave mode against a scripted master on the bus (`args.peer`: its address and write/read steps, each run once the slave is ready for it), the FIFO watermark interrupts -- as ESP-IDF's i2c_slave drives it | the non-FIFO RAM, clock stretching, timing, timeouts, arbitration, 10-bit addresses, general calls |
| ESP32-C3/S3 GP-SPI2 (`esp_bus.lua`, `spi`) | a user transaction on CMD.USR: command, address, dummy and data phases out of and into W0-W15, full or half duplex; a device's `cs` is its CS line number (0-5), selected while MISC's CSn_DIS is clear (or held with CS_KEEP_ACTIVE); TRANS_DONE and the interrupt -- ESP-IDF's spi_master in CPU mode; DMA (DMA_CONF's TX/RX enables: the data through GDMA's SPI2 channel, past W0-W15's 64 bytes) when named as `plugins/esp32c3.lua`'s `spi2`, which takes this model into the GDMA's script | multi-line modes, LSB-first, slave mode, segmented transfers |

No QEMU models these (Espressif's fork has the ESP32's I2C only, and no
nRF at all), so tests/firmware/bus_check.py checks them on real driver
stacks by what the devices give back: tests/firmware/io/nrf52840-bus.json
with firmware/io/nrf52-bus (nrfx), and machines/esp32c3.json and
esp32s3.json with I2C0 and SPI2 added, running firmware/esp-bus (ESP-IDF).
 `"log": true` on a controller writes
each transaction as a `hwtrace {...}` line on stderr -- the bus-level
records of docs/hw-trace.md, which `diff --ref hw:` compares against a
logic analyser's export.

tests/firmware/io/g474-bus.json is a complete board (an STM32G474 on the
library with all four devices), and firmware/build_io.sh builds a HAL
application that uses them: an EEPROM boot counter, a page write, the
sensor, a drawn frame, HELLO.TXT read through the flash's FAT volume and
a LittleFS formatted and mounted in its second MiB. Run twice, the
counters say 2: the files were written back.

### Fuzzing through the bus devices (PLAN.md M33 FT-5)

A device spec's `"fuzz": true` gives the device a stream of the fuzz input
of its own, named `<controller>.<spec "name", or the type>` (`"fuzz":
"NAME"` names it); two devices of one controller on the same stream (two
unnamed sensors) are refused -- give each a `"name"`. The input is then *typed*: the magic `LBS1`, then
records `u8 name length, name, u8 kind, u16le data length, data` to the
end. The record with the empty name is the default stream -- what
`"unmapped": "fuzz"`, the MMIO models, `"net"`/`"usb"` with `"fuzz": true`,
injections and `dev:fuzz_input` read, as they read a plain input -- and a
named record is read only by its device. An input without the magic is all
default stream, as it always was. `src/fuzz/streams.zig` has the format.

| Device | Stream (kind) | What it does |
|---|---|---|
| `sensor` | replies (1): entries `u8 register, u8 n, n bytes` | a read starting at register R takes R's next unused entry, its n bytes first, then the model |
| `at24c`, `spinor` | patches (3): entries `u32le offset, u16le n, n bytes` | laid over the contents at the exec's first access (a run-local overlay: never written to the host file); a write or erase there replaces them |
| a sensor's `"int": {"line": L, "every": N}` | deltas (2), the stream `<name>.int`: `u32le` gaps | its data-ready pin: a pulse on the controller's irq line L (an index into its `irqs`) every N instructions, each next gap from the stream while it lasts; `"hold": H` keeps the line high for H instructions instead (a level, for the ESP32-C3's matrix, which latches no edge; the next rise no sooner than the fall) (the controller forwards its timer: the STM32 I2C, the nRF TWIM and SPIM, the ESP I2C and SPI; on any other -- the STM32 SPI -- `"int"` is refused) |
| `"net": {"fuzz": "NAME"}` | frames (4), the stream NAME: entries `u16le length, the frame` | the port's received frames, in order -- `"fuzz": true`'s format, from the record in place of the default stream |
| `"usb": {"fuzz": "NAME"}` | transfers (5), the stream NAME: `"fuzz": true`'s records (below) | the host's side, one URB at a time, from the record in place of the default stream |

With no record for it, or once its stream is used up, a bus device answers
as its model does, so a typed seed with empty records is the modelled run.
A `"net"` or `"usb"` port on a named stream is silent without its record
-- a record of that name and another kind is not its record -- and a
record used up ends the run as the default stream does (the port is what
drives the firmware). `ladybug fuzz` refuses to start (exit 3, naming the
record) when no seed holds the record of a named port: a plain seed has to
be wrapped as that record first. The port keeps its own place in the
record, starts again at every input, and its place is part of a snapshot
(as the default stream's is). Two ports cannot read one name. A name is at
most 64 bytes. The mutator changes a frames record a frame at a
time (havoc inside one frame, a big-endian 16-bit window at a boundary
value, a frame cut, padded, duplicated, dropped or swapped) and a transfers
record a transfer at a time (a SETUP's wValue, wIndex or wLength at a
boundary value with its data stage kept to wLength, bRequest, the request
type, an OUT's bytes or length, the endpoint; a transfer duplicated,
dropped, a bus reset put before it), so the entries after the change are
read where they were.
`ladybug fuzz`'s standalone mutator knows the kinds: a reply's length and
bytes at boundary values, entries duplicated, dropped or re-addressed; gaps
halved, doubled, made small, bursts inserted; a patch's 1/2/4-byte windows
at boundary values, its offset nudged, patches grown or added -- each one
time in three left to the byte-level havoc instead. A crash file is the
whole input: `ladybug emu --machine M --input CRASH --start ...` replays it,
and a `--console-input` campaign's with `--console-in CRASH` (the console
gets the default record, the devices their named ones, as in the campaign).
The mutator mutates the record a device reads (of two with one name, the
first) and copies through what it cannot reach -- records past the 32nd,
entries past the 256th, a partial entry or header at the end.
`tests/firmware/fuzz_bus_check.py` (the gate's `fuzz-bus`) finds the planted
bugs of firmware/io/stm32g474-busfuzz this way.

To the solver (`ladybug fuzz --solve-stalled`, `emu --sym fuzz:STREAM`;
docs/cli.md) a sensor's reply bytes are variables: the device says which
byte of its stream each read hands over (`dev:fuzz_took`), and an answer
rewrites that byte in its record. A storage's patches (an overlay by
address) and the interrupt gaps (time, not data) stay concrete; the
default record's bytes are variables as a plain input's are.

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

A CAN controller's model gets a CAN port with `"can": {}` (no keys): its
frames come only from a linked set's CAN link (docs/link.md); unlinked,
what it sends goes nowhere and is never acknowledged.

`"@NAME"` for the socket is Linux's abstract namespace (no file; QEMU's
`addr.abstract=on`), which avoids the 108-byte limit on a socket's path.

`"pcap": FILE` writes every frame both ways to a pcap file (Ethernet,
timestamped with the machine clock as microseconds) -- open it in
Wireshark. `"loopback": true` hands every transmitted frame back to the
receiver. `"wake": true` is for a linked set's Ethernet end (docs/link.md):
the link arms the device's timer 15 at each arrival, for a MAC model that
takes frames as events (opencores_eth.lua); it means nothing to a port
that is not linked. Such a model must leave timer key 15 to the link --
schedule it only from `dev:net_next()`, in its `tick` for that key --
since nothing keeps a machine's device from arming the key for something
else, and the link would then move its deadline. A MAC model polls for frames with a host-poll timer
(`dev:host_poll`), as a UART polls the console. `emu --json` (and an MCP
run's result) has `net`: per port, its `backend` and the frames and bytes
each way.

## Ethernet MACs

| Model | Covers | Leaves out |
|---|---|---|
| `plugins/lib/lan9118.lua` (`lan9118`; QEMU's MPS2 boards at 0x40200000, IRQ 13) | QEMU's hw/net/lan9118.c register for register: the PIO data and status FIFOs, TX command A/B with offsets and padding, RX offset and end alignment with the CRC word, RX_DP_CTRL, the MAC CSRs through MAC_CSR_CMD, the PHY over MII (link up, autonegotiation done), the address filter, the EEPROM's MAC (`args.mac`), INT_STS/INT_EN/IRQ_CFG with the pin's polarity, PHY loopback, soft reset | as QEMU: FIFO level interrupts but RSFL/TSFF, the GP timer's ticks, 16-bit mode, flow control |
| `plugins/lib/stm32_eth.lua` (`eth`; STM32F2/F4/F7 at 0x40028000, IRQ 61) | the Synopsys MAC and DMA as ST's HAL_ETH drives them: enhanced (8-word) or normal descriptors, chained or ring, poll demands, a frame over several buffers, DMASR/DMAIER and the interrupt, MACFFR's filter, CRC stripping (CSTF/APCS), MDIO to a LAN8742A at `args.phy_addr` | checksum offload (CIC ignored), MMC counters, PTP, VLAN, flow control, timing |
| `plugins/lib/esp32_emac.lua` (`emac`; the ESP32 at 0x3ff69000, interrupt source 38; M29 CV-2) | stm32_eth.lua's MAC and DMA at the ESP32's offsets (DMA registers at 0x000, EMAC_EXT at 0x800 kept as written, the MAC at 0x1000), the LAN8742A at `args.phy_addr` -- ESP-IDF's esp_eth with its LAN87xx driver runs on it (tests/firmware/emac_check.py: lwIP's ARP, pings, a TCP echo and a UDP reply to io/netpeer.py) | as stm32_eth.lua; EMAC_EXT's clock gating |
| `plugins/lib/opencores_eth.lua` (`open_eth`; the ESP32-C3 and ESP32-S3 at 0x600cd000, interrupt source 0, as Espressif's QEMU fork has them with `-nic ...,model=open_eth`; M33 FT-12) | the fork's hw/net/opencores_eth.c function for function: MODER (RST, RXEN/TXEN's edges, PRO, IAM, BRO, PAD, HUGEN), INT_SOURCE/INT_MASK and the line, PACKETLEN, TX_BD_NUM, the MII registers and the fork's DP83848C at address 1 (link up), MAC_ADDR (`args.mac`), HASH; the 128 descriptors at 0x400, a transmit on every descriptor write (the frame from guest memory, padded and cut as the fork does), reception with the address filter, MINFL padding, zeros for the FCS, BUSY on a full ring -- ESP-IDF's `CONFIG_ETH_USE_OPENETH` driver with its DP83848 driver runs on it (machines/esp32c3-openeth.json; the gate's `link-openeth`: the console, the frames and 14M instructions of trace the fork's, and lwIP's ARP, ping and TCP echo over a linked set against a QEMU pair's). Frames arrive as events on a linked end with `"wake": true`; from a socket, TAP or pcap by `args.poll` (instructions; the machine file sets 0) | collisions and the TX status they would set, MII timing, MIIMODER's divider, CTRLMODER's flow control, TXCTRL (storage, as the fork); a link that goes down; a transmit over 16 KiB (HUGEN). On the ESP32 the fork puts it at 0x3ff69000, source 38, where the chip's own EMAC is (esp32_emac.lua): no machine file here has it there |
| `plugins/lib/esp_wifi_port.lua` (`wifi_port`; the ESP32-C3 at 0x60033000, interrupt source 0; M33 FT-12) | not a MAC: the device half of the ESP Wi-Fi stub (docs/hle.md), a paravirtual port only plugins/hle/esp_wifi.lua's handlers drive -- the station's state, its events, Ethernet frames out as they are and in while connected (for the station's address or a group's; a queue of 32), the interrupt; `"wake"` on a link, `args.poll` otherwise | everything of Wi-Fi: 802.11 framing, the radio, encryption, the soft-AP, scans; there is no QEMU device to follow |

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

## The USB port

```json
{ "name": "otg_fs", "plugin": "stm32_otg.lua", "model": "otg", "base": "0x50000000", "size": "0x40000", "irq": 67,
  "usb": { "usbip": "@ladybug-usb", "exit_on_detach": true } }
```

gives a device controller model the host side of one USB link. The port
moves URBs and nothing else; what a controller does with them -- SETUP
into its receive FIFO, IN packets from its transmit FIFOs, NAKs, STALLs --
is the model's. The model takes the host's events one at a time and hands
back each URB's result:

| | |
|---|---|
| `dev:usb_next()` | `"reset"`; or `"urb", id, ep, is_in, setup, data, length, flags` (`setup` the 8 bytes on endpoint 0, else nil; `data` the OUT bytes; `length` the IN length wanted; `flags` USB/IP's transfer_flags, 0x40 a zero-length packet after a full last one); or `"unlink", id` (drop it: cancelled, timed out, the client left); or nil |
| `dev:usb_done(id, status, data \| actual)` | URB `id` is done: status 0 or a negative errno (-32 EPIPE for a STALL, -75 EOVERFLOW), the IN data or the count of OUT bytes taken |
| `dev:usb_pending()` | is an event waiting (false with no port) |

Where the host's URBs come from -- one of:

| Key | |
|---|---|
| `"usbip": ADDR` | a USB/IP server (the protocol of Linux's usbip-host and vhci-hcd, Documentation/usb/usbip_protocol.rst) listening on a Unix socket (a path, or `@NAME` in the abstract namespace) or TCP (`HOST:PORT`, `PORT`: 127.0.0.1 unless a host is given). It exports one device, bus ID `1-1`; OP_REQ_DEVLIST and OP_REQ_IMPORT are answered from the device's own descriptors -- once the firmware connects, the port resets it and reads its device and configuration descriptors, as a hub driver would, before it answers. After an import each USBIP_CMD_SUBMIT is an URB and its RET_SUBMIT the model's result; CMD_UNLINK cancels one (RET_UNLINK -ECONNRESET, or 0 if it had finished); a SET_FEATURE(PORT_RESET) to the port, which is how vhci-hcd resets a device, is a bus reset. Clients may come and go. What arrives when is the host's: not reproducible |
| `"fuzz": true` | the fuzz input, once the run has one: a bus reset, then one URB at a time, the next once the last is done or timed out. A record is a byte `h` -- bit 6 set: a bus reset; else the endpoint in bits 3:0 -- then for endpoint 0 an 8-byte setup packet and, for an OUT request, wLength bytes of data (fewer if the input ends: a short data stage); for another endpoint a 2-byte little-endian length and, unless bit 7 (IN) is set, that many bytes. When the input is used up and the last URB is done, the run ends `grace` instructions later (default 20000), so the firmware handles it |

`"record": FILE` writes each URB a USB/IP client sends in the fuzz input's
format: a session recorded against the real driver stack is a seed.
`"timeout": N` ends an URB the model has not finished in N instructions
with -ETIMEDOUT (default 50000 with `fuzz`: an IN the firmware never
answers does not hang an exec; none with `usbip`, whose client unlinks).
`"exit_on_detach": true` ends the run (stop `input-exhausted`) when the
client that imported the device disconnects, so a scripted session gives
`emu --json` a result. `emu --json` (and an MCP run's result) has `usb`:
per port its `backend`, `urbs`, `setups`, `in_bytes`, `out_bytes`,
`stalls`, `errors`, `resets`, `unlinks`, `timeouts`, `imports`, and the
`vid`, `pid` and `configuration` the firmware's answers gave.

With the kernel's USB/IP client (root: `modprobe vhci-hcd`, `usbip attach
-r 127.0.0.1 -b 1-1` against a TCP `"usbip": "3240"`) the device would be
a local USB device -- ladybug never loads a module or changes the host's
configuration; python/ladybug/usbip.py is a user-mode client that
does what vhci-hcd and the usb core do (port resets, GET_DESCRIPTOR at
address 0, SET_ADDRESS, the descriptors and strings, SET_CONFIGURATION)
and then a CDC-ACM session:

    python3 -m ladybug.usbip @ladybug-usb --cdc          # a running ladybug
    python3 -m ladybug.usbip --run app.elf -M board.json --cdc --record seed.bin

## USB device controllers

| Model | Covers | Leaves out |
|---|---|---|
| `plugins/lib/stm32_otg.lua` (`otg`; STM32F2/F4/F7/L4 OTG_FS at 0x50000000, IRQ 67) | the Synopsys DWC2 core in device mode, slave (FIFO) mode, as ST's HAL PCD/LL_USB and TinyUSB's dwc2 drive it: the shared receive FIFO's status entries (GRXSTSR/GRXSTSP; SETUP data then "setup done", OUT data then "transfer complete", STUP and XFRC raised as the "done" entry is popped; GRXFSIZ's depth: a full FIFO NAKs), a transmit FIFO per IN endpoint (its window, DIEPTXFx, DTXFSTSx, TXFE at half-empty or empty by TXFELVL, through DIEPEMPMSK), DxEPCTL (MPSIZ and EP0's MPS code, USBAEP, EPTYP, TXFNUM, STALL -- EP0's cleared by a SETUP --, CNAK/SNAK and NAKSTS, EPENA cleared at a transfer's end, EPDIS and EPDISD), DxEPTSIZ (XFRSIZ and PKTCNT counted down a packet at a time, STUPCNT), DxEPINT, DAINT/DAINTMSK, GINTSTS/GINTMSK and the interrupt, GRSTCTL's core reset and FIFO flushes (at once; AHBIDL always set), DCTL's soft connect and global NAKs, DSTS (full speed, the frame number from the clock), GSNPSID 0x4F54281A (the F4's 2.81a), GHWCFG1-4 (`args` override them) | DMA mode, host mode, isochronous endpoints, OTG (SRP/HNP), LPM, suspend and resume, remote wakeup, SOF interrupts but with SOFM unmasked (one per `args.sof` instructions), data toggles (no retries), timing |
| `plugins/lib/nrf_usbd.lua` (`usbd`; nRF52840/52833/52820 USBD at 0x40027000, IRQ 39) | ENABLE (EVENTCAUSE.READY at once) and USBPULLUP; the events, INTEN/INTENSET/INTENCLR and the interrupt; EasyDMA for the control, bulk and interrupt endpoints -- TASKS_STARTEPIN[n] copies EPIN[n].PTR/MAXCNT into the endpoint (STARTED, ENDEPIN[n], AMOUNT) for the host's next IN token (EP0DATADONE, or EPDATA and EPDATASTATUS), an OUT packet is ACKed into a free endpoint buffer (EP0 after TASKS_EP0RCVOUT; others by EPOUTEN; SIZE.EPOUT[n], EP0DATADONE or EPDATA) and TASKS_STARTEPOUT[n] copies it out (ENDEPOUT[n]); SETUP (BMREQUESTTYPE..WLENGTHH, EP0SETUP); TASKS_EP0STATUS lets the status stage end, TASKS_EP0STALL stalls; SET_ADDRESS done by the hardware (USBADDR); EPSTALL/HALTED; bus reset; FRAMECNTR | isochronous endpoints, SHORTS, suspend/resume, SOF events but with INTEN.SOF, DPDM driving, data toggles, POWER's USB events (the firmware is told by its board code, as TinyUSB's BSP does from USBREGSTATUS), timing |
| `plugins/lib/rp2040_usb.lua` (`usbctrl`; the RP2040's USBCTRL, its DPRAM at 0x50100000 and registers at 0x50110000 as one 0x14000 region, IRQ 5) | device mode: CONTROLLER_EN and PULLUP_EN (the connect; the port is polled only from then on), a SETUP into the DPRAM with SETUP_REC, buffer 0 of each endpoint's BUF_CTRL taken by an IN token (AVAILABLE and FULL) or filled by an OUT packet (FULL and LEN written back), BUFF_STATUS, TRANS_COMPLETE for a LAST buffer, STALL (EP0's with EP_STALL_ARM, which a SETUP clears), bus reset, INTR/INTE/INTF/INTS, DEV_SOF and SOF_RD; the aliases (write-1-to-clear registers clear what any alias names). Checked by the pico-examples' dev_lowlevel (library_check.py rp2040-usb) | host mode, double buffering, isochronous endpoints, data toggles, per-endpoint NAK/STALL interrupts, suspend/resume, the PHY, timing |

The model runs each URB as a host controller would: on endpoint 0 the
SETUP (always ACKed), data packets of the endpoint's MPS in the request's
direction, the status stage; on other endpoints IN tokens until a short
packet or a full URB, OUT packets (and a ZLP for URB_ZERO_PACKET). A
packet goes when the endpoint is enabled, not NAKing and (IN) its data is
in the FIFO; otherwise it is NAKed and tried again at the next chance --
after each host poll (`args.poll`, default 2000 instructions) and each
register write that may let it move. A STALL ends the URB with -EPIPE.
Host events are taken once the device has been soft-connected (PWRDWN
set, SDIS clear) for `args.debounce` instructions (default 50000: a host's
attach debounce, shortened, which also skips the moment between a HAL's
core init and its device init); control transfers start `args.gap`
instructions (default 5000) after the last ended, as a host's go in later
frames -- ST's core stalls EP0 IN on the last data packet's interrupt, and
a SETUP must come after that. `"log": true` writes a line per control
transfer (`usb: setup 80 06 00 01 00 00 12 00 -> 18 bytes: 12 01 ...`).

Both run the host side the same way (`args.poll`, `debounce`, `gap`,
`recovery`, `log`). QEMU has no USB device controller to compare with:
its hw/usb/hcd-dwc2.c is the same core in host mode (the Raspberry Pi's),
and it has neither the STM32 OTG nor the nRF USBD. The cross-check is a
second driver: firmware/build_io.sh f407tusb builds TinyUSB's dcd_dwc2
for the same F407 board, and n52usb TinyUSB's dcd_nrf5x for an nRF52840
(tests/firmware/io/nrf52840-usb.json); both enumerate and echo through the
same session as ST's stack.

tests/firmware/io/f407-usb.json is a complete board; firmware/build_io.sh
f407usb builds ST's STM32 USB Device library (v2.11.7) CDC-ACM on the F4
HAL PCD, echoing what the host writes to it, with a planted bug: a length
byte in SEND_ENCAPSULATED_COMMAND's data trusted into a 16-byte stack
buffer. tests/firmware/io_check.py's `usb` part enumerates it over USB/IP
with the client above, records the session, replays it through the fuzz
input, and fuzzes from it (`ladybug fuzz --start pc=usb_idle` with
`"usb": {"fuzz": true}`) until the overflow crashes it.
