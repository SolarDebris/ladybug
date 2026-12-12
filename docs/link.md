# Linked machines

`ladybug link FILE` runs several machines in one process on one clock,
joined by links (PLAN.md M33 FT-12; src/core/linkset.zig). Each member is a
machine file and an image, booted as `ladybug emu` boots them; the machine
files do not change. There are UART links (stage 1), Ethernet links and
CAN buses (stage 3), snapshots of a set and members that are Lua scripts
(stage 2); a 2.4 GHz radio comes later (PLAN.md FT-12).

```sh
ladybug link pair.json --max-time 50ms
ladybug link pair.json --json --trace-dir T --link-log L > run.json
ladybug link pair.json --replay-member b --link-log L --trace-dir T2
ladybug link pair.json --max-time 5ms --link-log L --snapshot-out at5.lblink
ladybug link pair.json --restore at5.lblink --link-log L2
```

## The link file

```json
{"link": 1,
 "quantum": "auto",
 "members": {
   "a": {"machine": "lm3s6965evb-link.json", "image": "ping.elf", "hz": 50000000},
   "b": {"machine": "lm3s6965evb-link.json", "image": "pong.elf", "hz": 50000000}},
 "links": [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200, "delay_ns": 0}],
 "stop": "all"}
```

Paths are relative to the link file. Members run in the file's order,
which changes nothing but the order of the work.

- `hz`: how many machine ticks (instructions, and the time skipped asleep)
  a second a member without a timebase runs. Required without one,
  refused with one (the machine's `timebase` is its time).
- `quantum`: the slice, in ns, or `"auto"` -- the least latency of the
  links (1 ms with none). Never longer than a link's latency: a byte sent
  in a slice cannot arrive before it ends. `--quantum` overrides it.
- `links`: a `uart` link joins two devices, `member:device` (the machine
  file's peripheral names), never a device to itself. A device is the end
  of one link at most. Any peripheral with a plugin model can be an end
  (a `"builtin"` one cannot: it has no console): the link takes what it
  writes to its console and answers its console input. Stage 1 checks
  UARTs only -- uart.lua's PL011 -- and that is what an end is for; a
  device that never uses its console carries nothing.
  `baud` (default 115200) sets the character time (10 bits); `delay_ns`
  adds to it. The latency is the two.
  An `ethernet` link joins two devices with packet ports, or more (a
  hub): `{"kind": "ethernet", "ends": ["a:eth", "b:eth"], "rate":
  100000000, "delay_ns": 0, "pcap": "wire.pcap"}` -- see below. A `can`
  link is a bus of two devices with CAN ports or more: `{"kind": "can",
  "ends": ["a:can1", "b:can1"], "bitrate": 500000, "pcap": "bus.pcap"}`
  -- see below.
- A member with `"script"` in place of a machine is a scripted peer:
  `{"script": "peer.lua", "model": "peer", "args": {...}}` -- see "A
  scripted peer" below.
- `stop`: `any` (default: at the boundary after any member stops), `all`
  (after every member has), or a member's name. `--max-time T` stops at
  set time T (ns, or `us`, `ms`, `s` after the number) whatever the rule.
  A stop is seen at a boundary on the slice's grid (a multiple of the
  slice): a `--max-time` that cuts a slice short after a member stopped
  in it ends the run `max_time`, that member `stopped` with a `stop_ns`
  still ahead -- the boundary the rule will hold at, which is where the
  set ends if it is saved there and restored.

## Time

Set time is ns. A member's time is its machine clock times its timebase's
`tick_ns`, or its clock at `hz` (floored to the ns). Each slice, every
member that has not stopped runs until its time reaches the slice's end
(`Session.runUntil`): a core awake runs the instructions to it, one
asleep skips ahead to it at most -- the rest of the sleep is the next
slice's -- and with several cores the turn under way is cut there, as an
instruction budget cuts it. None of this can be seen by the guest: over a
link that delivers nothing, a member's trace is its solo `emu` trace (the
`link-uart` gate check runs corpus programs so). Then the links carry
what was sent.

**What sent and received does not depend on the slice.** Two rules make
it so:

1. A byte leaves at the time of the instruction that wrote it -- the
   member's clock to that instruction, even in the middle of a block --
   not the block's start a device reads its clock at (on a machine
   without exact time). A run cut inside a block resumes it in the next
   slice, so its start can lie in the slice before.
2. A slice ends before anything at its last tick: a member whose clock
   reaches the boundary stops there before the device deadlines due on
   that tick fire or an interrupt is taken (a sleep skips to the
   boundary and stops), so they come after the boundary's arrivals.

So a byte written at time t in the slice [B, B + Q) -- t >= B -- arrives
at t + L or later, and Q <= L puts that at or after B + Q, the boundary
it is put in at, where the receiver has answered no query at or after
its first tick. Each arrival is at the receiver's first tick at or after
its time, never pushed behind an answered query, whatever Q is: a
one-core member's run is the same for every slice length. (The
`link-uart` check's `slices` part: a store in a block a boundary cuts,
and one on a boundary's first tick arriving on a UART poll's tick, at
four slice lengths.) One exception remains: an instruction whose extra
ticks carry a member's clock past a boundary (a RISC-V WFI's TB tail)
leaves it there, and an arrival before its new clock waits for its next
query.

With several cores, QEMU's round-robin turns go on through the cuts. A
link's arrival arms no deadline in stage 1 (a UART model looks at its
input when it polls or when DR is read), so even a several-core member's
turns do not depend on the slice yet; a link kind that arms a device's
deadline at an arrival kicks the running core as any new deadline does,
and then the turns depend on the slice -- deterministic for a given link
file and slice, not the member's solo schedule. `"schedule": "threads"`
is refused.

## A UART link

What the end device writes to its console (`dev:console_write`, a native
plugin's `console_write`) goes on the wire, not to the console. Each byte
leaves when the line is free and no sooner than the sender's time, and
arrives a character time (plus the delay) after it leaves. What arrives
is the device's console input (`dev:console_read`, `console_pending`): at
each boundary the bytes on the wire are put into the receiving end's
timeline (src/emu/io/input_log.zig) at the first tick of the receiver's
clock at or after their arrival -- never before a query it has already
answered -- so the device sees a byte from its time on, whatever the
slice. A UART receives this way when its model takes console input:
uart.lua's PL011 with `"args": {"rx": "console"}`, which raises its
receive interrupt at its next poll (tests/firmware/link/lm3s6965evb-link.json
is machines/lm3s6965evb.json with that on UART1).

## An Ethernet link

An end is a peripheral whose machine file gives it a packet port
(`"net"`, src/emu/io/netdev.zig) with no source of its own -- no
`socket`, `tap`, `pcap_in`, `fuzz` or `loopback`; `"net": {}` will do,
and its own `"pcap"` is kept. What the MAC model sends (`dev:net_send`)
goes on the link, and what arrives is what it receives
(`dev:net_pending`, `dev:net_recv`): no model changes.
tests/firmware/link/an385-eth-a.json and -b.json are two MPS2-AN385s
(lan9118.lua) so, and machines/esp32c3-openeth.json is an ESP32-C3 on the
OpenCores MAC Espressif's QEMU fork gives it (opencores_eth.lua; below).

Each end has its own transmit line (full duplex: no collisions); a frame
goes to every other end. It leaves when its sender's line is free and
no sooner than the sender's time -- the instruction whose write sent it,
as a UART byte -- holds the line for its wire time (preamble 8 bytes,
the frame padded to 60, FCS 4, gap 12, at `rate` bits a second, default
100 Mb/s; floored to the ns), and arrives that time plus `delay_ns`
after it leaves. The latency, and so the auto slice, is the shortest
frame's: 84 bytes, 6.72 us at 100 Mb/s.

At each boundary the frames on the wire go into each receiving port's
queue at the receiver's first tick at or after their arrival; the device
gets a frame once the clock it reads (`dev:icount`) reaches that tick. The
queue is ordered by that tick, then the arrival in ns, then the sending
end and its sequence -- not by the boundary that put a frame in, which
the slice moves. With the invariant above (a frame put in at B arrives
at or after B, and the receiver has taken no frame whose tick is not
before B's) every query sees the same frames whatever the slice. An
arrival arms no deadline: the model finds a frame when it looks (on a
register read, on its own poll), as from a socket.

**An end that is told.** A MAC that takes a frame as an event -- QEMU
hands its model the frame when it has one, and the model raises its
interrupt there -- asks for that in its port: `"net": {"wake": true}`.
The link then arms the device's timer 15 at the first queued frame's
tick, as a radio end's (below): `tick(self, dev, 15, now)`, which wakes a
sleeping core; the model takes every frame due (`dev:net_pending`,
`dev:net_recv`) and arms the timer again at `dev:net_next()`. Such a model
needs no poll, so alone it arms nothing and its machine's time is what it
would be without a wire. plugins/lib/opencores_eth.lua is one: the
OpenCores Ethernet MAC as Espressif's QEMU fork models it
(hw/net/opencores_eth.c), which ESP-IDF drives as `CONFIG_ETH_USE_OPENETH`.
machines/esp32c3-openeth.json is machines/esp32c3.json with it, where the
fork's esp32c3 has it under `-nic ...,model=open_eth`; an ESP32-C3 needs
no `hz` (the machine has a timebase, 8 ns an instruction):

```json
{ "link": 1,
  "members": { "esp": { "machine": "machines/esp32c3-openeth.json", "image": "openeth/flash.bin" },
               "b":   { "machine": "an385-eth-b.json", "image": "client.elf", "hz": 25000000 } },
  "links": [ { "kind": "ethernet", "ends": ["esp:eth", "b:eth"], "pcap": "wire.pcap" } ] }
```

The link's timing is the same for it: its frame leaves at the descriptor
write that sent it. The gate's `link-openeth` check runs this pair
(firmware/esp32c3/openeth, ESP-IDF's esp_eth and lwIP, answering the
AN385's lwIP client: ARP, a ping, a TCP echo), cut and restored
mid-exchange, and against the same pair on QEMU -- the fork's esp32c3 and
qemu-system-arm joined by `-netdev stream`. The model keeps what arrives
while its receiver is off (up to 256 frames, as QEMU queues them) and
takes it when RXEN is set; a frame that finds no empty RX descriptor is
dropped with the MAC's BUSY interrupt, as on the fork.

**A Wi-Fi station as an end.** machines/esp32c3-wifi.json is an ESP32-C3
whose ESP-IDF application uses Wi-Fi: Espressif's Wi-Fi libraries are
replaced at their API by high-level handlers, and the station's frames --
Ethernet II at that API -- leave and arrive by the packet port of
plugins/lib/esp_wifi_port.lua, a `"wake"` end like open_eth's
(docs/hle.md, "The ESP Wi-Fi stub"). Its end is `"esp:wifi"`; its
address is by default machines/esp32c3-openeth.json's, 52:54:00:12:34:56,
so two of these (or one of each) on a link need a `"mac"` of their own in
the port's args:

```json
  "members": { "esp": { "machine": "machines/esp32c3-wifi.json", "image": "wifi/flash.bin" }, ... },
  "links": [ { "kind": "ethernet", "ends": ["esp:wifi", "b:eth"], "pcap": "wire.pcap" } ]
```

The link is what an access point's wired side would carry, and its timing
is an Ethernet link's, not a radio's: a frame leaves at the instruction
of the `esp_wifi_internal_tx` that sent it and takes its wire time at the
link's `rate`. A frame that arrives while the station is not connected is
dropped at the port (counted, and in the link's pcap): a peer that speaks
first -- the AN385 client's ARP request at power-on -- has to ask again.
There is no QEMU pair to compare this with (the fork has no Wi-Fi); the
gate's `link-wifi` check runs the AN385 client against the station
(firmware/esp32c3/wifi: ESP-IDF's station example with openeth's
servers), lays the exchange beside link-openeth's frame for frame, and
cuts and restores the set mid-exchange and in the disconnection. The
application is ESP-IDF's station example with a static address, those
servers and a list of refused calls added, built with
`CONFIG_ESP_TASK_WDT_INIT=n` (`firmware/build_esp32c3.sh wifi`).

`"pcap"` (relative to the link file) writes every frame as it left, its
departure in set time as a nanosecond pcap, in departure order.

## A CAN link

An end is a peripheral whose machine file gives it a CAN port (`"can":
{}`, src/emu/io/candev.zig): the model library's bxCAN (stm32.lua's
`can`, the F1/F2/F4's CAN1) has one, and tests/firmware/link/f407-can-a.json
and -b.json are two STM32F407s so. The model offers a frame
(`dev:can_send`), says where its controller is (`dev:can_online`: off the
bus in initialisation or sleep, on it, or listening only) and takes what
arrives (`dev:can_recv`): other nodes' frames and its own frames'
confirmations, a 16-byte SocketCAN frame each.

All ends share one bus at `bitrate` (default 500 kb/s, at most 1 Mb/s;
a bit's time floored to the ns). A frame offered at the sender's time --
the instruction whose write offered it -- is ready from the next bit
boundary. When the bus is idle at a bit boundary S, the frames ready by
S arbitrate: the least arbitration field wins (the base identifier, then
RTR or SRR, IDE, the extension and RTR: a standard frame beats an
extended one of the same base, a data frame its remote frame; equal
fields from two ends, a bus error on hardware, go by the ends' order).
The winner holds the bus for its bits -- SOF to EOF, stuff bits counted
exactly (the CRC-15 computed, a stuff bit after five equal bits up to the
CRC's end) -- then 3 bits of intermission; the rest wait for the next
idle bit. It is acknowledged if another end is on the bus at S; then it
arrives, at its EOF, at every other end on the bus or listening, and its
sender gets its confirmation at that time. Unacknowledged, it reaches
nobody and is tried again at the next idle bit -- unless it is one-shot
(bxCAN's NART), which is confirmed "not acknowledged", as a one-shot
frame that loses arbitration is "arbitration lost". Only an end on the
bus transmits: a frame offered by an end off it or listening only (a
controller in initialisation, sleep or silent mode), or not yet on the
bus when its end leaves it or listens only, or when the model aborts it
(`dev:can_abort`, bxCAN's ABRQ), is taken back -- it contends in no round
beginning at or after that time, and its sender gets it confirmed
"withdrawn" the link's latency later (so at or after any boundary the
withdrawal is learnt at). One already on the bus then is sent. A
receiver gets only the data bytes the frame carried: none past its DLC,
none of a remote frame. Error frames, error
counters and bus-off are not modelled; neither is `delay_ns` (a bus's
propagation is inside its bit time).

The latency is the shortest frame's 44 bits (88 us at 500 kb/s): a
round that begins in a slice ends at or after its boundary. The link
resolves a round at the first boundary after it begins, when every frame
offered and every mode change before it is in, so a frame or
confirmation is put in at or after the boundary it arrives in -- the
invariant above -- and the bus's order does not depend on the slice.
Arrivals arm no deadline: bxCAN finds them on its poll (every
`args.poll` instructions, 1000 by default) and when a status register is
read.

`"pcap"` writes every acknowledged frame as it went on the bus (its start
S) in a nanosecond pcap of SocketCAN frames (link type 227), in bus
order.

## A radio link

`{"kind": "radio", "ends": ["a:radio", "b:radio", ...], "loss": 0,
"seed": 1, "pcap": "air.pcap"}`: one 2.4 GHz medium that two or more
radios share. An end is a peripheral with a packet port (`"net": {}`, as
an Ethernet end's) whose model speaks radio frames through it --
plugins/lib/nrf.lua's `radio`, the nRF52 RADIO in its BLE and Nordic
modes at 1 Mb/s and 2 Mb/s and in IEEE 802.15.4 at 250 kb/s
(tests/firmware/link/nrf52840-radio-a.json and -b.json are two nRF52840
DKs for Zephyr's Bluetooth samples, nrf52840-154-a.json and -b.json the
same two for its 802.15.4 samples; `ladybug scaffold` on an nRF52 image
wires the same models).

**A frame** is what the model hands `dev:net_send` when it starts to
transmit: a 12-byte header, little endian, then the bits on air after
the preamble -- the address, then everything to the CRC's last bit as it
is sent (whitened if the sender whitens), first bit on air in bit 0 of
the first byte, the last byte padded with zeros. The model computes the
CRC and the whitening itself, so these are the bits a sniffer would see.

| header | |
|---|---|
| u16 | the frequency in MHz |
| u8 | the mode: 0 BLE 1 Mb/s, 1 BLE 2 Mb/s, 2 Nordic 1 Mb/s, 3 Nordic 2 Mb/s, 4 IEEE 802.15.4 (250 kb/s; the "address" is the SFD, one byte, the preamble four) |
| u8 | flags. Bit 0: the sender whitened what follows the address. Bits 1-3: the address's bytes on air; bits 4-7: the preamble's (0 in either: the mode's own lengths -- for BLE and Nordic's modes four address bytes and a preamble of one byte at 1 Mb/s, two at 2; for IEEE 802.15.4, mode 4, one "address" byte, the SFD, and a preamble of four) |
| u64 | the tick of the sender's clock at which the first preamble bit is on air |

**Its time.** The frame leaves at the header's tick, not at the
instruction that handed it over: a model's event is handled at the first
block boundary at or after its time (a block is at most 64 instructions;
a sleeping core is woken at the tick), and the model works out its
START from the event's own time. The link believes the header within 8
us of the hand-over, before it or after (the first bit is a chain delay
after START). A frame whose header says a time outside that is timed at
the bound, and counted: the link's `late` (the header's time was more
than 8 us before the hand-over -- a member slower than 8 MHz, whose block
can be longer than that; a model that learnt of its event late) and
`early` (more than 8 us after) in the JSON, and in the text summary's
link line when either is not 0. Both are 0 for a model that keeps event
time on a 64 MHz machine, and the gate's `link-radio` check holds its
pairs to that; a count that is not 0 says the air's times are not the
model's. The counts are of this run (a restored run counts from the
restore). The link waits for no line -- two ends may transmit at once --
and takes its bytes at the mode's rate (8 us a byte at 1 Mb/s, 4 at 2,
32 in IEEE 802.15.4).
A frame arrives at every other end at its ADDRESS time, start plus the
preamble and the address as the header gives them (40 us for BLE at 1
Mb/s, 24 at 2), and never sooner than 24 us after its start: the first
moment a receiver can tell it is there. An IEEE 802.15.4 frame arrives
24 us after its start, not at its SFD 160 us in: its energy is on the
channel from its first symbols, and a clear channel assessment under way
at another radio must find it (the receiving model works out the SFD's
time, where it takes the frame or does not). The link's latency for the slice
is 16 us -- those 24 less the 8 us -- so `"quantum": "auto"` is 16 us.
That floor is BLE's shortest: a frame whose preamble and address are
shorter still -- a Nordic 2 Mb/s frame with one preamble byte and a
three-byte address, 16 us -- arrives at 24 all the same, 8 us after its
ADDRESS, and its receiver's events are that much late (not fixed: the
slice's bound would have to follow the shortest frame a set can send).

**Arrivals** are queued as an Ethernet end's, in the receiver's ticks,
and the link arms the receiving device's timer 15 at the first queued
frame's tick -- `tick(self, dev, 15, now)`, waking a sleeping core.
`dev:net_recv()` gives a linked port's frame and, as a second value,
that tick; `dev:net_next()` the tick of the next one queued (it may be
in the future), or nil.

**Who hears what** is each receiving model's to decide from its own
state at the frame's time; the link gives every frame to every other
end. nrf.lua's RADIO takes a frame if it has been in RX on the frame's
frequency and mode since before the address began and one of its enabled
addresses is the frame's; the frequency is FREQUENCY as the START that
began the reception read it, so a write while receiving retunes the next
one. Two frames that overlap in time on one frequency corrupt each other
for a receiver there (the one it takes ends with CRCERROR), whichever
began first and whether or not the other was one it would have taken --
a third radio's frame for somebody else jams as well as any, and one
that was on air before the receiver's own frame began as well as one
that begins inside it -- frames of different modes too: a BLE frame over
an 802.15.4 one corrupts it, and the other way. Every frame is remembered with its frequency
while it is on air, whatever the radio was tuned to when it arrived: a
radio that retunes meets the frames already on the frequency it comes
to, and leaves behind those on the one it left. (One exception: a frame
is given at its ADDRESS, so one whose address ends after another's END
event is not seen to have overlapped it by its preamble.) There is no
distance and no power: every
radio hears every other at `args.rssi`, and no frame captures a
receiver over another. `loss` is the probability (0 to 1; default 0)
that one receiver loses one frame, decided by a hash of `seed`, the
sending end, the frame's sequence number at that end and the receiving
end -- the same frames in every run and for every slice.

`"pcap"` writes the BLE frames as they left, each at its first bit in
set time, as LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256; nanosecond pcap):
the RF channel from the frequency, the access address, then the address,
the PDU and the CRC, and the PHY in the flags. Wireshark reads it. The
access address is the first four bytes on air after the preamble,
whatever address length the header gives (a BLE frame's is four; a frame
in a BLE mode with a shorter or longer address is written wrong). The
PDU and CRC are written dewhitened (flag 0x0001) when the header says
the sender did not whiten them, or whitened them on a BLE channel's
frequency -- the link then takes that channel's sequence off, as a BLE
receiver would; whitened off the BLE channel grid they are written as
sent, the flag clear. A frame in a Nordic mode is not Bluetooth and has
no record.

`"pcap_154"` in its place writes the IEEE 802.15.4 frames, each at its
first bit, as LINKTYPE_IEEE802_15_4_WITHFCS (195; nanosecond pcap): the
PSDU, as many bytes as the PHR says, the FCS its last two. A link writes
one capture: `"pcap"` and `"pcap_154"` together are refused, and each
leaves the other mode's frames out (a snapshot of the set holds one
capture's position per link).

**IEEE 802.15.4.** nrf.lua's RADIO in MODE 15 (docs/model-library.md)
puts the frame on the link as above: the SFD in the address's place,
then the PHR and the PSDU with its FCS, not whitened. A receiver takes
it if it was in RX on the frequency by 104 us after the first bit and
its SFD register is the frame's. What every end does with the same
arrivals: a clear channel assessment (CCASTART: 128 us, a sample every
32) finds a frame that is on its frequency at one of its samples --
energy whatever the frame's mode, a carrier only for an 802.15.4 one --
so two radios whose assessments end before either's frame begins both
transmit and the frames collide, as on air; energy detection (EDSTART)
reads `args.rssi` while a frame is there (as the nRF52840 scales it:
dBm + 92), and energy under CCACTRL's threshold is not found: a RADIO
without `args.rssi` hears at -50 dBm, under the -47 Zephyr's driver
sets. `args.log` puts every assessment, TXEN and frame that came on the
machine's log. An acknowledgement is the
guest's own work: Zephyr's nrf_802154 driver times it with a TIMER, the
PPI and an EGU from the frame's end, and its first bit is on the link
192 us after the frame's last (aTurnaroundTime), to the tick. The gate's
`link-154` check runs Zephyr's echo_server and echo_client over 6LoWPAN
so, against BabbleSim's run of the same sources.

A scripted peer ("A scripted peer" below) can be an end: it gets every
frame and sends its own, header and all (a peer's ticks are ns).
tests/firmware/link/peer_radio_jam.lua is a jammer the gate runs beside
a beacon and an observer: one that transmits over each frame it hears,
and one that is on the advertiser's next channels before the advertiser
is. tests/firmware/link/peer_154.lua is one beside the 802.15.4 pair:
it transmits over a frame (the frame is not acknowledged), it holds
the channel (the members' assessments find it busy and they back off),
and it sends frames of its own with the FCS right -- to a member, which
acknowledges, and to an address or a PAN nobody has, which nobody does.

Not modelled: propagation delay, fading and capture (who wins a
collision is the rule above, not power), a transmission cut short by its
sender (it is on the link whole from its START), 802.15.4 levels by
distance (every frame is at `args.rssi` for CCA, ED and the LQI), the
energy of a frame that is not 802.15.4 before the link gives it (at its
address: a CCA or ED whose last sample is in a 1 Mb/s frame's first
17.4 us ends before the RADIO has the frame, and does not find it), the
Coded PHY and Nrf_250Kbit (nrf.lua's RADIO stops the machine with a
plugin error naming the mode at TXEN or RXEN in one -- but in a run that
has a fuzz input, where the mode may be the input's doing and an error
would end the campaign: there the enable is ignored, logged once, and
the radio stays DISABLED, so a guest that waits for READY runs to its
budget).

## Logs and replay

`--link-log D` writes each end's arrivals to `D/<member>.<device>.lbinput`,
an input log (docs: src/emu/io/input_log.zig's format) of the member's
machine file and image: a record per arrival at the key it was put in
at, and a last record of the set time the set ended at and why (its
stop rule, or `--max-time`). `--replay-member M --link-log D` builds
member M alone and feeds its ends from those logs; what it sends goes
nowhere. It runs until it stops on its own or reaches the set's end --
whatever the stop rule, which names members not there -- and so reaches
the state it had in the set, trace for trace; `ended` is the set's
reason. A member that is the end of no link has no log, and is refused
(it ran as `emu` runs it). An Ethernet end's log is of kind "frames"
(the header's word after the version): a record a frame, keyed by the
receiver's tick of arrival and its place among the frames at that tick,
each written once no later boundary can put a frame before it, and only
the frames that arrived by the set's end. `--replay-member` puts them in
the port's queue at their ticks; `emu --replay-input` refuses such a log.
A CAN end's log is the same, of kind "can": its records the frames it
received and its own frames' confirmations; replayed alone, what the
member offers goes nowhere and its confirmations come from the log.
The log of a member's only console
receiver is also `emu --replay-input`'s: `ladybug emu -M M IMG
--replay-input D/b.uart1.lbinput --trace` replays it with the debugger,
reverse execution and `diff` on one side without the other.

## A scripted peer

A member can be a Lua script in place of a machine: the other end of a
UART, a node on a CAN bus or a host on an Ethernet link, when the real
other end is not firmware you have (a modem, a sensor, a gateway) or
not worth booting.

```json
"members": {
  "a": {"machine": "lm3s6965evb-link.json", "image": "ping.elf", "hz": 50000000},
  "p": {"script": "peer_pong.lua", "model": "peer", "args": {"think_ns": 50000}}},
"links": [{"kind": "uart", "ends": ["a:uart1", "p:tty"], "baud": 115200}],
"stop": "a"
```

The script is a plugin as a peripheral model is (docs/plugins.md: the
same sandbox, the same `return { name = ..., models = { ... } }`); the
peer is one instance of its model `"model"` (default `"peer"`), created
with `"args"`. It has no registers (`read` and `write` must exist and
are never called), no machine, no image and no `hz`. Its `dev` is its
ends, one of each kind at most -- the device name after `p:` in a link
is only the end's name in logs:

| | |
|---|---|
| a UART link | `dev:console_write(bytes)` sends; `dev:console_read()` is the next byte that has arrived, or nil; `dev:console_pending()` |
| a CAN link | `dev:can_online(1)` joins the bus (a peer starts off it); `dev:can_send(frame)`, `dev:can_recv()`, `dev:can_pending()`, `dev:can_abort(tag)` -- the 16-byte frames and confirmations of docs/plugins.md |
| an Ethernet link | `dev:net_send(frame)`, `dev:net_recv()`, `dev:net_pending()` |
| a radio link | the same three with radio frames ("A radio link"), and `dev:net_next()`; an arrival is a `tick` with key 15 as any |
| time | `dev:icount()` is set time in ns; `dev:schedule(key, t)` arms timer `key` (0 to 14; 15 is the link's and an error) for set time `t` |
| | `dev:log(text)` (and `print`) write the peer's log: its console in the output |

A peer runs no instructions; it handles events. `create(dev, args)` runs
at set time 0, before anything else (what it sends leaves then). After
that the set calls `tick(self, dev, key, now)`:

- with the key of a timer that is due, `now` its deadline or later;
- with key 15 when something has arrived for it -- a UART byte, a frame,
  a CAN confirmation -- at the time it arrived (`now`). One call for
  everything that arrived at that ns: read until there is no more.

Events are handled in time order, a timer due at some ns before the
arrival at that ns. What a peer sends from an event leaves at the
event's time, so a link's latency holds for a peer as for a machine --
its answer to a byte cannot arrive before the byte's own arrival plus
the latency -- and a peer's run does not depend on the slice: the
`link-peer` gate check runs a UART and a CAN exchange in four slices
and compares the machine's trace. A timer armed for `now` or earlier
fires again at once; a script that does it without end is stopped
(100000 events at one ns).

A peer sees nothing of the host, so that its run is the same every
time. `tostring`, `print` and `string.format("%s")` give a table, a
function, a userdata (`dev`) or a thread as its type's name -- `table`,
not `table: 0x55d0c0a1e2f0` -- or as its own `__tostring` or `__name`;
`%p` is an error. There is no clock but `dev:icount()`, no `os` or `io`,
and `math.random` is the instance's own generator, saved with it
(docs/plugins.md). What is left to the script: do not let the order of
`pairs` or `next` over a table whose *keys* are tables, functions or
userdata reach what it sends or logs -- such keys are placed by their
addresses, which differ from run to run (string, number and boolean
keys are in the same order every run); do not use `collectgarbage
("count")` for anything but a log line; and raise errors with strings.

A peer never stops, and has no say in the stop rule (`"stop"` cannot
name it; `any` and `all` are about the machines; a set of peers alone
needs `--max-time`). A script error -- in `create`: the set is not set
up, exit 3; in `tick`: the set stops at that boundary, the member
`stopped` with the message, exit 3 -- is a plugin's error.

Everything else is a member's: its ends have link logs, written on the
script's hash (`--replay-member p` runs the peer alone from them and
reaches the same log and event count; a log recorded under another
script is refused); a snapshot holds its state -- `self` as a model's
is saved (its `save`, or a copy: docs/plugins.md), its timers, its time
and the arrivals it has yet to be told of -- and restores only under
the same script, `"model"` and `"args"`. On a restore `create` runs first, as it must to make
the instance, and what it sent or logged is discarded: the saved state
replaces it. The peer has no trace (`--trace-dir` writes none for it).

tests/firmware/link/peer_pong.lua (a UART line answered from a timer)
and peer_can_b.lua (a CAN node that plays a whole dialogue with ST's HAL
on an STM32F407) are the examples the gate runs.

## Snapshots

`--snapshot-out F` saves the whole set where the run ends (its stop
rule, or `--max-time`); with `--snapshot-at T`, at the first boundary at
or after set time T, and the run goes on. `--restore F` starts from the
saved set in place of power-on. A set is saved only at a boundary, where
every wire is empty: what was sent has been put in at its receiver, for
its time. A set restored runs on as the set that was saved would have --
the `link-snap` gate check cuts the UART, two-core, Ethernet and CAN
pairs with traffic in flight and compares traces, link logs, pcaps,
consoles and states with the run that was not cut.

The file (`LBLINK`, version 2; src/core/linksnap.zig has the layout)
ends with a SHA-256 of itself, checked before anything in it is read: a
file cut short or changed is refused. It holds every
member's own snapshot whole (docs/snapshot-format.md), what stopped a
member that has stopped, each console so far, and what the coordinator
holds that no member does: line-free times and counts, a UART end's
received bytes and when each arrived, the frames in an Ethernet or CAN
port's queue, a CAN bus's pending offers and its ends' modes, the
arrivals not yet written to a link log and the frames not yet in a
pcap. It also holds each link log and pcap as written so far, so a
restored run writes them whole: byte for byte the uncut run's, and
`--replay-member` replays a member from them from power-on.

- **All or nothing.** A restore checks the whole file before it changes
  anything: its checksum and version; every count against the bytes
  there are and the set's own sizes, every stop, mode and flag against
  the values there are (nothing in a file is taken for a pointer); the
  slice against the links' latencies; that the link file describes the same set (the
  members, their order and `hz`, each link's kind, ends and speed -- not
  paths, the stop rule, the slice or a pcap's name, which may differ);
  every member's snapshot against its machine file, image and plugins,
  as `emu --restore` checks one. A refusal says which, exits 3 and runs
  nothing. There is no `--force` for a set.
- `--max-time` before the snapshot's time is a usage error (exit 2).
- **The slice.** A restored set runs at the slice it was saved with
  unless `--quantum` gives another. Boundaries stay on the slice's grid
  (multiples of it): a set saved at a `--max-time` off the grid has its
  next boundary at the next multiple, so it ends where the uncut run
  ends.
- **Logs and pcaps.** `--link-log` on a restore needs a snapshot saved
  by a run that wrote link logs (the records before it are in the
  snapshot), and a link whose file names a `pcap` one saved with that
  pcap; otherwise the restore is refused.
- **Traces.** With `--trace-dir`, a restored run's trace is the rest of
  the run. The line of each core's last instruction before the snapshot
  is the restored run's first, not the saving run's last: it is not
  final until the next instruction starts (an interrupt taken first
  redoes it with the state after its entry, as in QEMU's `-d cpu`). A
  run that ends by saving leaves those lines out, so its trace followed
  by the restored run's is the uncut trace.
- A scripted peer's state is in the file; the script it restores under
  must be the same, byte for byte.
- Two snapshots of the same state need not be the same bytes: a Lua
  model's table is serialised in the order it iterates in, which a
  restore can change. A set stopped by a plugin error cannot be saved;
  neither can a member replayed alone (`--replay-member`), which is not
  the set.

## Output

Text: each member's console (a scripted peer's log and its count of
events), its stop and clock, the bytes (and for
Ethernet and CAN the frames) each link carried, and where the set ended. `--json`: one `ladybug.link/1` object
(docs/json.md). `--trace-dir D`: each member's trace (emu `--trace`'s
lines) in `D/<member>.trace` and its log lines in `D/<member>.log`.
`--state-hash`: emu's state hash per member. The exit status is the first
stopped member's (in the file's order), as emu's, or 0; 2 for a usage
error, 3 for a link file or member that cannot be set up.
