"""Memory maps and minimal UART models shared by the oracles and the harness.

A board here is only what an instruction-level oracle needs to boot an image:
RAM/flash regions, where the vector table is at reset, and which UART's
transmit register becomes stdout. Everything else in the peripheral window is
modelled as "reads return 0, writes are ignored", which is also what the
harness expects ladybug's generic machine to do for unmodelled devices.

Boards are also loadable from a Fuzzware `config.yml` (the corpus images in
firmware/ ship with one), so every research image gets a memory map without
anyone typing it in.
"""

from __future__ import annotations

import dataclasses
import os
from typing import Optional


@dataclasses.dataclass
class Region:
    name: str
    base: int
    size: int
    kind: str = "ram"          # ram | mmio | alias
    target: Optional[str] = None  # alias: name of the region it mirrors
    file: Optional[str] = None  # raw file to load at base (Fuzzware style)
    file_offset: int = 0


@dataclasses.dataclass
class Uart:
    kind: str                  # cmsdk | pl011 | stm32 | nrf | none
    base: int


@dataclasses.dataclass
class Board:
    name: str
    cpu: str                   # cortex-m0 | cortex-m3 | cortex-m4 | cortex-m7
    regions: list
    vtor: int                  # where SP/PC are read from at reset
    uart: Uart
    qemu_machine: Optional[str] = None   # system-level oracle, if QEMU models it
    ladybug_machine: Optional[str] = None  # machines/<x>.json, when it exists


# Peripheral window + System Control Space, read-as-zero. The SCS is not a real
# model: SysTick/NVIC do nothing under the unicorn oracle.
_PERIPH = [
    Region("periph", 0x40000000, 0x20000000, "mmio"),
    Region("ppb", 0xE0000000, 0x00100000, "mmio"),
]

BOARDS = {
    # ARM MPS2 + AN385 FPGA image. Our own tests target this.
    "mps2-an385": Board(
        "mps2-an385", "cortex-m3",
        [Region("ssram1", 0x00000000, 0x00400000),
         Region("ssram23", 0x20000000, 0x00800000)] + _PERIPH,
        vtor=0x0, uart=Uart("cmsdk", 0x40004000),
        qemu_machine="mps2-an385",
        ladybug_machine="tests/firmware/machines/mps2-an385.json"),
    # TI Stellaris LM3S6965 evaluation board.
    "lm3s6965evb": Board(
        "lm3s6965evb", "cortex-m3",
        [Region("flash", 0x00000000, 0x00040000),
         Region("sram", 0x20000000, 0x00010000)] + _PERIPH,
        vtor=0x0, uart=Uart("pl011", 0x4000C000),
        qemu_machine="lm3s6965evb", ladybug_machine="lm3s6965evb"),
    # STM32F103 (blue pill / Nucleo-F103RB). Flash is aliased at 0 on reset,
    # but images are linked at 0x08000000 and the first words there are used.
    "stm32f103": Board(
        "stm32f103", "cortex-m3",
        [Region("flash", 0x08000000, 0x00020000),
         Region("flash_alias", 0x00000000, 0x00020000, "alias", target="flash"),
         Region("sram", 0x20000000, 0x00005000)] + _PERIPH,
        vtor=0x08000000, uart=Uart("stm32", 0x40013800),
        qemu_machine=None, ladybug_machine="stm32f103"),
    # ST STM32VLDISCOVERY (STM32F100RB, Cortex-M3). QEMU models it.
    "stm32vldiscovery": Board(
        "stm32vldiscovery", "cortex-m3",
        [Region("flash", 0x08000000, 0x00020000),
         Region("flash_alias", 0x00000000, 0x00020000, "alias", target="flash"),
         Region("sram", 0x20000000, 0x00002000)] + _PERIPH,
        vtor=0x08000000, uart=Uart("stm32", 0x40013800),
        qemu_machine="stm32vldiscovery",
        ladybug_machine="tests/firmware/machines/stm32vldiscovery.json"),
    # Netduino Plus 2 (STM32F405RG, Cortex-M4F). QEMU models it.
    "netduinoplus2": Board(
        "netduinoplus2", "cortex-m4",
        [Region("flash", 0x08000000, 0x00100000),
         Region("flash_alias", 0x00000000, 0x00100000, "alias", target="flash"),
         Region("ccm", 0x10000000, 0x00010000),
         Region("sram", 0x20000000, 0x00020000)] + _PERIPH,
        vtor=0x08000000, uart=Uart("stm32", 0x40011000),
        qemu_machine="netduinoplus2",
        ladybug_machine="tests/firmware/machines/stm32f4.json"),
    # STM32F4xx (F405/F407/F429): 1 MiB flash, 128 KiB SRAM, 64 KiB CCM.
    "stm32f4": Board(
        "stm32f4", "cortex-m4",
        [Region("flash", 0x08000000, 0x00100000),
         Region("flash_alias", 0x00000000, 0x00100000, "alias", target="flash"),
         Region("ccm", 0x10000000, 0x00010000),
         Region("sram", 0x20000000, 0x00030000)] + _PERIPH,
        vtor=0x08000000, uart=Uart("stm32", 0x40011000),
        qemu_machine=None, ladybug_machine=None),
    # BBC micro:bit v1 (nRF51822, Cortex-M0). QEMU models it.
    "microbit": Board(
        "microbit", "cortex-m0",
        [Region("flash", 0x00000000, 0x00040000),
         Region("ficr_uicr", 0x10000000, 0x00002000),
         Region("sram", 0x20000000, 0x00004000),
         Region("romtable", 0xF0000000, 0x00001000, "mmio")] + _PERIPH,
        vtor=0x0, uart=Uart("nrf", 0x40002000),
        qemu_machine="microbit", ladybug_machine=None),
    # nRF52832/nRF52833 (Cortex-M4F): 512 KiB flash, 128 KiB RAM.
    "nrf52": Board(
        "nrf52", "cortex-m4",
        [Region("flash", 0x00000000, 0x00080000),
         Region("ficr_uicr", 0x10000000, 0x00002000),
         Region("sram", 0x20000000, 0x00020000)] + _PERIPH,
        vtor=0x0, uart=Uart("nrf", 0x40002000),
        qemu_machine=None, ladybug_machine=None),
    # Mirrors machines/cortex-m-generic.json: 1 MiB flash at 0, 256 KiB SRAM
    # at 0x20000000, a PL011 at the LM3S6965's UART0 address.
    "cortex-m-generic": Board(
        "cortex-m-generic", "cortex-m3",
        [Region("flash", 0x00000000, 0x00100000),
         Region("sram", 0x20000000, 0x00040000)] + _PERIPH,
        vtor=0x0, uart=Uart("pl011", 0x4000C000),
        qemu_machine=None, ladybug_machine="cortex-m-generic"),
}


def _int(v) -> int:
    return v if isinstance(v, int) else int(str(v), 0)


def from_fuzzware(config_path: str, cpu: str = "cortex-m4") -> Board:
    """Build a Board from a Fuzzware config.yml memory_map."""
    import yaml

    with open(config_path) as f:
        cfg = yaml.safe_load(f)
    here = os.path.dirname(os.path.abspath(config_path))
    regions = []
    entry_base = None
    first_file_base = None
    for name, r in (cfg.get("memory_map") or {}).items():
        base, size = _int(r["base_addr"]), _int(r["size"])
        perms = str(r.get("permissions", "rwx"))
        kind = "mmio" if name in ("mmio", "nvic") or base >= 0x40000000 and "x" not in perms else "ram"
        if name == "irq_ret":
            continue  # Fuzzware's own exception-return trampoline
        f = r.get("file")
        if f:
            f = os.path.normpath(os.path.join(here, f))
            if first_file_base is None or base < first_file_base:
                first_file_base = base
        if r.get("is_entry"):
            entry_base = base
        regions.append(Region(name, base, size, kind, file=f,
                              file_offset=_int(r.get("file_offset", 0))))
    vtor = entry_base if entry_base is not None else (first_file_base or 0)
    # Fuzzware configs occasionally put the SCS inside a generic "nvic" region.
    return Board(os.path.basename(here), cpu, regions, vtor=vtor, uart=Uart("none", 0))


def get(name_or_config: str) -> Board:
    if name_or_config in BOARDS:
        return BOARDS[name_or_config]
    if os.path.isfile(name_or_config):
        return from_fuzzware(name_or_config)
    raise KeyError(f"unknown board {name_or_config!r}; known: {', '.join(BOARDS)}")
