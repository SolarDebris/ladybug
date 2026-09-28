#!/usr/bin/env python3
"""Translate a Fuzzware `config.yml` `mmio_models:` block into ladybug's
`--mmio-models` JSON. The two formats are nearly 1:1; this measures how close.

    fuzzware_to_models.py <fuzzware-config.yml> [out.json]

Mapping (Fuzzware site -> ladybug site), keyed by (pc, addr):
    constant    {val}                 -> {"model":"constant","value":val}
    set         {vals:[...]}          -> {"model":"set","values":[...]}
    bitextract  {mask,left_shift,size}-> {"model":"bitextract","bits":popcount(mask),"shift":left_shift}
    passthrough {init_val}            -> {"model":"passthrough"}   (init_val dropped: ladybug has none)
    unmodeled   {}                    -> {"model":"fuzz","width":access_size}

Notes it reports:
  - passthrough init_val is lost (ladybug passthrough starts at 0), and ladybug
    passthrough does not carry a write's value across a different pc.
  - Fuzzware bitextract masks bits that may be non-contiguous; ladybug's
    bitextract is (bits,shift), so a non-contiguous mask can only be
    approximated by its bit count.
  - Fuzzware keys by (pc, addr, access_size); ladybug keys by (pc, addr).
"""
import json
import sys

import yaml


def popcount(x):
    return bin(x).count("1")


def convert(cfg_path):
    cfg = yaml.safe_load(open(cfg_path))
    mm = cfg.get("mmio_models", {}) or {}
    sites, notes = [], []
    for kind, group in mm.items():
        for name, s in group.items():
            pc = s["pc"]
            addr = s["addr"]
            base = {"pc": hex(pc), "addr": hex(addr)}
            if kind == "constant":
                base.update(model="constant", value=hex(s.get("val", 0)))
            elif kind == "set":
                base.update(model="set", values=[hex(v) for v in s["vals"]])
            elif kind == "bitextract":
                mask = s.get("mask", 0)
                bits = popcount(mask) or (s.get("size", 1) * 8)
                if mask and (mask & (mask + 1)) != 0:
                    notes.append(f"bitextract at {hex(pc)}: non-contiguous mask {hex(mask)} approximated as {bits} bits")
                base.update(model="bitextract", bits=bits, shift=s.get("left_shift", 0))
            elif kind == "passthrough":
                base.update(model="passthrough")
                if s.get("init_val", 0):
                    notes.append(f"passthrough at {hex(pc)}: init_val {hex(s['init_val'])} dropped (ladybug has no init)")
            elif kind == "unmodeled":
                base.update(model="fuzz", width=s.get("access_size", 4))
            else:
                notes.append(f"unknown Fuzzware model kind {kind!r} at {hex(pc)} -> fuzz")
                base.update(model="fuzz", width=s.get("access_size", 4))
            sites.append(base)
    return {"sites": sites}, notes


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    out, notes = convert(sys.argv[1])
    dest = sys.argv[2] if len(sys.argv) > 2 else None
    if dest:
        json.dump(out, open(dest, "w"), indent=2)
    else:
        print(json.dumps(out, indent=2))
    by_model = {}
    for s in out["sites"]:
        by_model[s["model"]] = by_model.get(s["model"], 0) + 1
    print(f"# {len(out['sites'])} sites: " + ", ".join(f"{k}={v}" for k, v in sorted(by_model.items())),
          file=sys.stderr)
    for n in notes:
        print("# note:", n, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
