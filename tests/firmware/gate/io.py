"""The gate's checks of the target's world: buses, recorded hardware,
networking and USB, and the bus controllers and EMAC no QEMU models (PLAN.md
M31 ST-6).

--list's entries:

  io             io_check.py: the target's world (PLAN.md M28 W4) on
                 firmware/build_io.sh's images, as jobs on one line --
                 io (bus: an STM32G474 HAL application with the library's
                 I2C/SPI and busdev's EEPROM, sensor, SSD1306 and NOR
                 flash holding FAT and LittleFS, host files written back,
                 the display's PNG), io-hw (recorded hardware: every
                 importer, diff --ref hw: agreeing and each divergence
                 kind, bus-level compares, the replay model), io-net
                 (lwIP on the MPS2-AN385's LAN9118: a scripted peer's
                 ARP, pings, TCP echo and UDP over a socket on ladybug and
                 on QEMU, a pcap replayed twice to the same bytes, packet
                 fuzzing finding the planted overflow -- and from a typed
                 seed, the port on a named frames record (PLAN.md M33
                 FT-5), twice the same, replayed alone -- TAP refused with
                 the reason), io-usb (PLAN.md M28 IO-3: ST's USB Device
                 library CDC-ACM on the F407's OTG_FS, stm32_otg.lua,
                 exported over USB/IP and enumerated by a user-mode client
                 with CDC echoes and an unlink; the session recorded as a
                 seed; fuzzing it finds the planted overflow at the same
                 exec twice and the crash replays, and so from a typed
                 seed, the port on a named transfers record) (skipped
                 without the images; ~3 min)
  cv2-bus        bus_check.py: the nRF52's TWIM/SPIM (nrfx) and the ESP32-C3/
                 S3's I2C and SPI2 (ESP-IDF) on busdev.lua's devices, each
                 app's console and hwtrace lines (no QEMU models them)
  cv3-bus        bus_check.py: M30 CV-3's -- the nRF52840's SPIM3 hardware
                 chip select (nrfx), ESP-IDF's spi_master with DMA (GDMA's
                 SPI2 channel) and i2c_slave answering a master, on the
                 ESP32-C3 and S3
  model-draft    model_check.py (PLAN.md M31 RE-2): `ladybug model --from-log`
                 on recordings of the rehosting targets (the G474 bus
                 application's I2C1 and LPUART1, the AG-7 G474 trial's RCC,
                 the FE310's UART, MicroPython's TIMER1 with its interrupt),
                 each draft run in place of the hand-written model against
                 the recording, the Lua's answers against modelgen's
                 simulator, whole boards drafted, and drafts carried to the
                 other G474 firmware (skipped without the images)
  esp32-emac     emac_check.py: ESP-IDF's esp_eth on the ESP32's EMAC
                 (esp32_emac.lua) answering io/netpeer.py's ARP, pings, TCP
                 echo and UDP (the fast build)
  link-uart      link_check.py (PLAN.md M33 FT-12): `ladybug link` -- two
                 LM3S6965EVBs ping-ponging over UART1 (link/link_uart.c),
                 traces and link logs identical across runs, member order
                 and the slice; each member replayed alone from its link
                 log (and by emu --replay-input), under every stop rule;
                 a byte stored mid-block or on a boundary's tick seen
                 alike at four slice lengths; corpus runs linked over
                 their UARTs trace as they do solo; a two-core member; the
                 consoles against two qemu-system-arm over a socket
  link-eth       link_eth_check.py (PLAN.md M33 FT-12 stage 3): two
                 MPS2-AN385s over an Ethernet link, the io apps' lwIP echo
                 server and the echo client (io/an385-net-client) -- ARP,
                 a ping, a TCP echo, the client's exit; traces, link logs
                 and the link's pcap identical across runs, member order
                 and four slices; each member replayed alone from its
                 link log; refusals; the consoles and each side's frames
                 against two qemu-system-arm -M mps2-an385 over -netdev
                 stream; the client against the server on an STM32F407,
                 deterministic and replayed alike (skipped without the
                 AN385 images; without QEMU or the F407 image the rest
                 runs, then it skips)
  link-can       link_can_check.py (PLAN.md M33 FT-12 stage 3): two
                 STM32F407s on a CAN bus (bxCAN, ST's HAL CAN,
                 io/stm32f407-can) -- simultaneous frames arbitrated, a
                 ping-pong, three mailboxes by identifier, an extended
                 frame by a list filter, a remote frame; consoles, the
                 bus's pcap against a hand-checked log with an
                 independent bit stuffer; traces, link logs and pcap
                 identical across runs, member order and four slices;
                 each member replayed alone; refusals (no QEMU has a CAN
                 bus on such a board; skipped without the image)
  link-snap      link_snap_check.py (PLAN.md M33 FT-12 stage 2): a
                 linked set saved at a boundary (LBLINK) and restored --
                 the UART ping-pong, its two-core pair, the Ethernet and
                 the CAN pairs, each cut at three set times with traffic
                 in flight (one off the slice's grid): the saved run's
                 trace followed by the restored run's is the uncut trace
                 per member; link logs, pcap, consoles, clocks, states
                 and the set's end as the uncut run's; --snapshot-at and
                 running on moves nothing; two cuts in a row; a member
                 replayed alone from a restored run's logs; refusals
                 (without the io images the pairs that need them are
                 skipped after the rest has run)
  link-peer      link_peer_check.py (PLAN.md M33 FT-12 stage 2): a
                 scripted peer -- link-uart's pinger answered by
                 link/peer_pong.lua, link-can's node A (ST's HAL CAN on
                 an STM32F407) by link/peer_can_b.lua playing node B:
                 consoles, the peer's log, the pcap's order; the same
                 twice, in the other member order and in four slices;
                 each member replayed alone; the set cut at three times
                 and restored; refusals and a script's error (the CAN
                 case skipped without the image, after the rest)
  link-radio     link_radio_check.py (PLAN.md M33 FT-12 stage 4): two
                 nRF52840s on a radio link running Zephyr 3.7.1's
                 Bluetooth samples on its own controller -- beacon and
                 observer (the observer prints the beacon), peripheral_hr
                 and central_hr (a connection, GATT discovery, heart rate
                 notifications); the frames on air against the Bluetooth
                 specification worked in the check (whitening, CRC-24,
                 the PDUs the samples' sources give, advertising
                 intervals, T_IFS, the transmit window, Channel Selection
                 Algorithm #2, sequence numbers, the PHY update's
                 instant); identical twice, in the other order and in
                 other slices, the end's snapshot byte for byte; each
                 member replayed alone; cut and restored; loss by seed;
                 the HR pair built for the RADIO's own TIFS; a third
                 radio jamming (a scripted peer; over a frame, and on
                 air before it) and the link's late and early counts;
                 the beacon on the machine `scaffold`
                 writes, unedited; refusals -- with BabbleSim's runs of
                 the same builds as the reference (skipped without
                 firmware/build_radio.sh's images; ~7 min)
  link-154       link_154_check.py (PLAN.md M33 FT-12 stage 5): two
                 nRF52840s on a radio link running Zephyr 3.7.1's
                 echo_server and echo_client over IEEE 802.15.4 (6LoWPAN,
                 UDP; Nordic's nrf_802154 driver on the RADIO's MODE 15)
                 -- the server's console, the frames on air against the
                 standard worked in the check (the FCS, every
                 acknowledgement 192 us after its frame to the tick, the
                 datagrams reassembled and echoed, UDP checksums), the
                 802.15.4 pcap; the RADIOs' own logs against the air
                 (every assessment 128 us and busy exactly when a sample
                 is in another's frame, every TXEN 41 us before its
                 frame, a frame within aTurnaroundTime of its
                 assessment, why a frame has no acknowledgement);
                 identical twice, in the other order and
                 in other slices, the end's snapshot byte for byte; each
                 member replayed alone; cut at four places and restored;
                 BabbleSim's run of the same sources as the reference
                 (what agrees exactly and what in content, said); a
                 scripted peer transmitting over a frame (no
                 acknowledgement; the client's timeout and the echo
                 again), holding the channel (the members'
                 assessments find it busy) and sending frames with a
                 right FCS to a member (acknowledged 192 us on), to
                 another address and another PAN (not); late and early
                 0; the server
                 on the machine `scaffold` writes, unedited (skipped
                 without firmware/build_radio.sh's images; ~1.5 min)
  link-openeth   link_openeth_check.py (PLAN.md M33 FT-12 stage 6): an
                 ESP32-C3 on the OpenCores MAC of Espressif's QEMU fork
                 (opencores_eth.lua, machines/esp32c3-openeth.json; ESP-IDF's
                 CONFIG_ETH_USE_OPENETH driver and lwIP) -- alone, its
                 console and frames the fork's; linked over Ethernet to
                 the AN385 lwIP echo client: ARP, a ping, a TCP echo, both
                 consoles; link logs, the pcap and states identical across
                 runs, member order and three slices; each member replayed
                 alone; the set cut three times mid-exchange and restored
                 as the uncut run; consoles and each side's frames
                 against the fork's esp32c3 and qemu-system-arm over
                 -netdev stream (skipped without the images; without the
                 fork or qemu-system-arm the rest runs, then it skips;
                 ~2 min)
  link-wifi      link_wifi_check.py (PLAN.md M33 FT-12 stage 6): an
                 unmodified ESP-IDF Wi-Fi station on the ESP32-C3 with
                 Espressif's Wi-Fi libraries replaced at their API (the
                 ESP Wi-Fi stub: plugins/hle/esp_wifi.lua,
                 plugins/lib/esp_wifi_port.lua, machines/esp32c3-wifi.json),
                 linked over Ethernet to the AN385 lwIP echo client -- it
                 connects, gets its address, answers ARP, a ping and a TCP
                 echo, is refused a scan, the soft-AP, promiscuous mode,
                 ESP-NOW, modem sleep and the soft-AP's interface with a
                 line each, reads its state back, disconnects, cannot
                 transmit, stops and deinitialises; the exchange frame for
                 frame against link-openeth's pair; link logs, the pcap
                 and states identical across runs, member order and three
                 slices; each member replayed alone; the set cut five
                 times (in the exchange, in the disconnection, at the
                 deinitialisation) and restored as the uncut run; the
                 application by name and, as a stripped image, by
                 address; a stub that is not whole refused. No QEMU
                 reference: the fork has no Wi-Fi
                 (skipped without the images; ~2 min)
"""

from . import C, HERE

CHECKS = [
    # PLAN.md M28 W4 (IO-1..IO-4): one line, a job per part.
    C("io", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "bus"], group="io", est=30),
    C("io-hw", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "hw"], group="io", est=60),
    C("io-net", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "net"], group="io", est=40),
    C("io-usb", [f"{HERE}/io_check.py", "--ladybug", "{lb}", "--only", "usb"], group="io", est=400),
    # The bus controllers no QEMU models (PLAN.md M29 CV-2): the nRF52's
    # TWIM/SPIM under nrfx, the ESP32-C3/S3's I2C and GP-SPI2 under ESP-IDF,
    # on busdev.lua's devices; skipped without the images.
    C("cv2-bus", [f"{HERE}/bus_check.py", "--ladybug", "{lb}", "--only", "nrf52,esp32c3,esp32s3"], mem=1, est=60),
    # ... and M30 CV-3's: SPIM3's hardware chip select, GP-SPI2 by GDMA,
    # the C3/S3 I2C as a slave.
    C("cv3-bus", [f"{HERE}/bus_check.py", "--ladybug", "{lb}", "--only", "nrf52-spim3,esp32c3-bus2,esp32s3-bus2"],
      mem=1, est=60),
    # PLAN.md M31 RE-2: draft models from recordings; skipped without the
    # images.
    C("model-draft", [f"{HERE}/model_check.py", "--ladybug", "{lb}"], mem=1, est=90),
    # ... and the ESP32's EMAC under ESP-IDF's esp_eth and lwIP, answering
    # io/netpeer.py (no QEMU has it); skipped without the image.
    C("esp32-emac", [f"{HERE}/emac_check.py", "--ladybug", "{fast}"], mem=1, est=40),
    # PLAN.md M33 FT-12 stage 1: machines linked over a UART on one clock --
    # two LM3S6965EVBs ping-ponging, deterministic in every order and slice,
    # each replayed alone from its link log, corpus runs linked as they run
    # solo, a two-core member, and the consoles of a QEMU pair.
    C("link-uart", [f"{HERE}/link_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=75),
    # ... stage 3: two AN385s over Ethernet, an lwIP echo client and server,
    # deterministic in every order and slice, replayed alone, and against a
    # QEMU pair's consoles and frames.
    C("link-eth", [f"{HERE}/link_eth_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=60),
    # ... and CAN: two F407s' bxCAN on one bus, arbitration and frame times
    # against a hand-checked log, deterministic in every order and slice,
    # replayed alone.
    C("link-can", [f"{HERE}/link_can_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=20),
    # ... stage 2: a set saved at a boundary and restored is the uncut set
    # (traces, link logs, pcaps, consoles, states), for all four pairs.
    C("link-snap", [f"{HERE}/link_snap_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=150),
    # ... and a member that is a Lua script: a UART line and a CAN
    # dialogue answered by a peer, in every slice, replayed, cut and restored.
    C("link-peer", [f"{HERE}/link_peer_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=40),
    # ... stage 4: two nRF52840s on a 2.4 GHz link, Zephyr's BLE controller
    # advertising, scanning and in a connection, the air against the
    # specification's known answers.
    C("link-radio", [f"{HERE}/link_radio_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], est=420),
    # ... stage 5: the same two on IEEE 802.15.4, Zephyr's echo pair over
    # 6LoWPAN: acknowledgements at their turnaround, CSMA-CA's assessments
    # against a peer that holds the channel, a collision and its recovery.
    # (ReleaseFast: the pair retires 16 million instructions a second of
    # traffic, and one run is 11.5 s of set time.)
    C("link-154", [f"{HERE}/link_154_check.py", "--ladybug", "{fast}", "--work", "{scratch}"], est=90),
    # ... stage 6: the ESP32-C3 on the fork's OpenCores MAC, alone against
    # the fork and linked to the AN385 echo client -- deterministic, replayed,
    # cut and restored, and against a QEMU pair.
    C("link-openeth", [f"{HERE}/link_openeth_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], mem=1, est=120),
    # ... its second half: an ESP-IDF Wi-Fi station with Espressif's Wi-Fi
    # libraries replaced at their API, linked to the same client -- against
    # link-openeth's exchange, deterministic, replayed, cut and restored.
    C("link-wifi", [f"{HERE}/link_wifi_check.py", "--ladybug", "{lb}", "--work", "{scratch}"], mem=1, est=120),
]

QUICK_TIER = ()
QUICK = {}
SUMMARY = {}
