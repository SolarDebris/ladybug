"""The gate's checks of the ESP32, ESP32-C3 and ESP32-S3 against Espressif's
QEMU fork: ESP-IDF's apps' consoles and traces, and the cores' ISA tests
(PLAN.md M31 ST-6).

--list's entries:

  esp32c3-hello  linux/esp32c3_hello.py: ESP-IDF's hello_world on the ESP32-C3,
                 two boots' console against Espressif's QEMU fork's
                 (skipped without firmware/build_esp32c3.sh's images); and
                 esp32c3-kernel, its trace from reset by fingerprint;
                 esp32c3-crypto (the fast build) and esp32c3-echo, M23's
                 crypto app and uart_echo (linux/esp32c3_crypto.py, _echo.py)
  esp32-hello    linux/esp32_hello.py: ESP-IDF's hello_world on the ESP32 (two
                 LX6 cores), two boots' console -- through the software reset
                 -- against Espressif's QEMU fork's, ESP-IDF's log timestamps
                 masked for now (skipped without firmware/build_esp32.sh's
                 images); esp32-kernel, both cores' trace from reset by
                 fingerprint, its first 55M instructions (the reference
                 build); and
                 esp32-isa, xtensa/esp32_isa.py: the ESP32 core's FPU,
                 booleans, options, run-time clock and two cores against the
                 fork's -M esp32 -kernel, trace for trace
  esp32s3-hello  linux/esp32s3_hello.py: hello_world on the ESP32-S3 (two
                 LX7 cores), two boots' console against the fork's
                 (firmware/build_esp32s3.sh's images); esp32s3-kernel, both
                 cores' trace from reset by fingerprint (the reference
                 build); esp32s3-isa, the LX7 core and every TIE opcode
                 against -M esp32s3 -kernel, trace for trace
  esp32s3-crypto linux/esp32s3_apps.py crypto: M29 CV-2's crypto app on the
                 S3's AES, SHA (the SHA-512 family), RSA, HMAC, DS and GDMA,
                 its console the fork's byte for byte (the fast build);
                 esp32s3-crypto-kernel, both cores' trace by fingerprint;
                 esp32s3-psram, the PSRAM app's console (the fork's -m 2M);
                 esp32s3-psram-oct(-kernel), the app on octal PSRAM (-m 4M
                 is_octal): console (timestamps masked) and 59M lines
"""

from . import C, HERE, REPO, KERNEL

CHECKS = [
    # ESP-IDF's hello_world on the ESP32-C3 against Espressif's QEMU fork
    # (PLAN.md M20, ESP32-C3): two boots' console, and the trace from reset by
    # fingerprint; skipped without the images (firmware/build_esp32c3.sh).
    C("esp32c3-hello", [f"{HERE}/linux/esp32c3_hello.py", "--ladybug", "{lb}"], mem=1, est=40),
    C("esp32c3-kernel", KERNEL + [f"{HERE}/riscv/expected/esp32c3-hello.kernel.sha1",
                                  "--machine", f"{REPO}/machines/esp32c3.json",
                                  f"{REPO}/firmware/images/esp32c3/hello_world/flash.bin"],
      mem=1, est=200),
    # M23's ESP32-C3 apps (PLAN.md E1): the crypto blocks' console (400M
    # instructions: on the fast build: ReleaseFast, the same code), and uart_echo
    # answering input recorded with --record-input, then replayed; skipped
    # without the images (firmware/build_esp32c3.sh apps).
    C("esp32c3-crypto", [f"{HERE}/linux/esp32c3_crypto.py", "--ladybug", "{fast}"], mem=1, est=30),
    C("esp32c3-echo", [f"{HERE}/linux/esp32c3_echo.py", "--ladybug", "{lb}"], mem=1, est=60),
    # The crypto app's trace: 400M instructions agree with the fork's
    # (recorded); the first 100M, through the SHA and AES self-tests, on the
    # fast build.
    C("esp32c3-crypto-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "100000000",
                                "--fingerprint", f"{HERE}/riscv/expected/esp32c3-crypto.kernel.sha1",
                                "--machine", f"{REPO}/machines/esp32c3.json",
                                f"{REPO}/firmware/images/esp32c3/crypto/flash.bin"], mem=1, est=200),
    # M33 FT-12's Ethernet app on machines/esp32c3-openeth.json (the fork with
    # -nic hubport,hubid=0,model=open_eth): its trace from reset through
    # the OpenCores MAC's driver, the PHY's negotiation and the link-up
    # event, 14M instructions by the fork's fingerprint; skipped without the
    # image (firmware/build_esp32c3.sh openeth).
    C("esp32c3-openeth-kernel", KERNEL + [f"{HERE}/riscv/expected/esp32c3-openeth.kernel.sha1",
                                          "--machine", f"{REPO}/machines/esp32c3-openeth.json",
                                          f"{REPO}/firmware/images/esp32c3/openeth/flash.bin"],
      mem=1, est=200),
    # ESP-IDF's hello_world on the ESP32 against Espressif's QEMU fork (PLAN.md
    # M23, ESP-2): two boots' console (200M instructions, the reference
    # build; ESP-IDF's log timestamps masked until the two-core schedule after
    # the APP_CPU starts is the fork's -- PLAN.md's ESP-2 entry), both cores'
    # trace from reset by fingerprint as far as it agrees (55M), and the ESP32
    # core's own tests against the fork's -M esp32 -kernel; skipped without
    # the images (firmware/build_esp32.sh).
    C("esp32-hello", [f"{HERE}/linux/esp32_hello.py", "--ladybug", "{fast}", "--mask-times"], mem=1, est=30),
    C("esp32-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "55000000",
                       "--fingerprint", f"{HERE}/xtensa/expected/esp32-hello.kernel.sha1",
                       "--machine", f"{REPO}/machines/esp32.json",
                       f"{REPO}/firmware/images/esp32/hello_world/flash.bin"], mem=1, est=200),
    C("esp32-isa", [f"{HERE}/xtensa/esp32_isa.py", "--ladybug", "{lb}"], mem=1, est=240),
    # The ESP32-S3 (PLAN.md M23, ESP-3): its LX7 core and the TIE (every
    # opcode the fork translates, three random cases each, the vector
    # unit's state read back) against the fork's -M esp32s3 -kernel, trace
    # for trace; skipped without the images (firmware/build_esp32s3.sh).
    C("esp32s3-isa", [f"{HERE}/xtensa/esp32_isa.py", "--ladybug", "{lb}", "--core", "esp32s3"], mem=1, est=240),
    C("esp32s3-hello", [f"{HERE}/linux/esp32s3_hello.py", "--ladybug", "{fast}"], mem=1, est=30),
    C("esp32s3-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "79000000",
                         "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-hello.kernel.sha1",
                         "--machine", f"{REPO}/machines/esp32s3.json",
                         f"{REPO}/firmware/images/esp32s3/hello_world/flash.bin"], mem=1, est=200),
    # M29 CV-2's ESP32-S3 apps (PLAN.md): the crypto blocks and GDMA, the
    # console the fork's byte for byte (455M instructions: the reference
    # build), and both cores' trace from reset by fingerprint; skipped
    # without the images (firmware/build_esp32s3.sh apps).
    C("esp32s3-crypto", [f"{HERE}/linux/esp32s3_apps.py", "crypto", "--ladybug", "{fast}"], mem=1, est=40),
    C("esp32s3-crypto-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "90000000",
                                "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-crypto.kernel.sha1",
                                "--machine", f"{REPO}/machines/esp32s3.json",
                                f"{REPO}/firmware/images/esp32s3/crypto/flash.bin"], mem=1, est=220),
    # ... and PSRAM (machines/esp32s3-psram.json against the fork's -m 2M):
    # the chip on SPI1's CS1, its pages in the cache window, GDMA to them.
    C("esp32s3-psram", [f"{HERE}/linux/esp32s3_apps.py", "psram", "--ladybug", "{lb}"], mem=1, est=40),
    # Its trace from reset, both cores, by the fork's fingerprint: the first
    # 77M of 81.8M (ladybug's agrees through 77,897,413; PLAN.md M29 CV-2).
    # ... and on octal PSRAM (PLAN.md M30 CV-3): the console (its log
    # timestamps from 258 ms on masked) and both cores' trace from reset by
    # the fork's fingerprint, the first 59M lines.
    C("esp32s3-psram-oct", [f"{HERE}/linux/esp32s3_apps.py", "psram-oct", "--ladybug", "{lb}"], mem=1, est=40),
    C("esp32s3-psram-oct-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "59000000",
                                   "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-psram-oct.kernel.sha1",
                                   "--machine", f"{REPO}/machines/esp32s3-psram-oct.json",
                                   f"{REPO}/firmware/images/esp32s3/psram-oct/flash.bin"], mem=1, est=200),
    C("esp32s3-psram-kernel", [f"{HERE}/mips/kernel_check.py", "--ladybug", "{fast}", "--max-insns", "77000000",
                               "--fingerprint", f"{HERE}/xtensa/expected/esp32s3-psram.kernel.sha1",
                               "--machine", f"{REPO}/machines/esp32s3-psram.json",
                               f"{REPO}/firmware/images/esp32s3/psram/flash.bin"], mem=1, est=200),
]

QUICK_TIER = ()
QUICK = {}
SUMMARY = {}
