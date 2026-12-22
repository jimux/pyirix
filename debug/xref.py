#!/usr/bin/env python3
"""Find callers of a kernel function by scanning the code for `jal <target>`.
Static; resolves caller PCs to the enclosing function via golden symbols.

  KELF=unix KSYMS=kernel_symbols.json python3 -m pyirix.debug.xref FUNCTION
"""
import bisect
import json
import os
import struct
import sys

from pyirix.debug.callgraph import load

ELF = os.environ.get("KELF", "/workspace/_golden_extract/unix")
SYMS = os.environ.get("KSYMS", "kernel_symbols.json")
EXECUTABLE = 0x4
REGION = 0xf0000000                     # a jal stays in its own 256 MB


def call_sites(elf, target):
    """Addresses of every `jal target`. ValueError if no code could reach it."""
    d, secs = load(elf)
    jal = struct.pack(">I", 0x0C000000 | ((target >> 2) & 0x03FFFFFF))
    hits, searched = set(), 0
    for flags, base, off, sz in secs:
        if not flags & EXECUTABLE or not sz or (base ^ target) & REGION:
            continue
        searched += sz
        blob = d[off:off + sz]
        at = blob.find(jal)
        while at >= 0:
            if at % 4 == 0:
                hits.add(base + at)
            at = blob.find(jal, at + 1)
    if not searched:
        raise ValueError(f"{elf} has no code in the 256 MB around 0x{target:08x}")
    return sorted(hits)


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    target_name = sys.argv[1]
    syms = json.load(open(SYMS))
    byname = {s["name"]: s["address"] & 0xffffffff for s in syms}
    funcs = sorted((s["address"] & 0xffffffff, s["name"]) for s in syms if s.get("type") == "FUNC")
    addrs = [a for a, _ in funcs]
    if target_name not in byname:
        print(f"{target_name} is not in {SYMS}", file=sys.stderr)
        return 2
    target = byname[target_name]
    try:
        hits = call_sites(ELF, target)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"=== callers of {target_name} @ 0x{target:08x} ===")
    for pc in hits:
        i = bisect.bisect_right(addrs, pc) - 1
        print(f"  0x{pc:08x}  in {funcs[i][1] if i >= 0 else '?'}")
    print(f"total call sites: {len(hits)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
