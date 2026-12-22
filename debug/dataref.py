#!/usr/bin/env python3
"""Find where a kernel address is referenced: as a stored 4-byte data word
(function pointer in a struct/table), and in code that builds it with lui and
addiu, ori or the offset of a load or store.

  KELF=unix KSYMS=kernel_symbols.json python3 -m pyirix.debug.dataref 0x88123456

The code is read in a straight line, without following branches, and a lui
counts for the next 64 instructions. References through $gp are not found.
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
LUI, ORI = 0x0f, 0x0d
ADDS = {0x09, 0x19}                                   # addiu, daddiu
LOADS = set(range(0x20, 0x28)) | {0x1a, 0x1b, 0x30, 0x31, 0x34, 0x35, 0x37}
STORES = set(range(0x28, 0x2f)) | {0x38, 0x39, 0x3c, 0x3d, 0x3f}
FPU = {0x31, 0x35, 0x39, 0x3d}                        # rt is no integer register
NEAR = 64


def data_words(d, secs, target):
    """Addresses of 4-byte words with this value."""
    word = struct.pack(">I", target & 0xffffffff)
    out = []
    for _flags, base, off, sz in secs:
        if not base or not sz:
            continue
        blob = d[off:off + sz]
        at = blob.find(word)
        while at >= 0:
            if at % 4 == 0:
                out.append(base + at)
            at = blob.find(word, at + 1)
    return out


def code_references(d, secs, target):
    """Addresses of instructions that complete this address after a lui."""
    target &= 0xffffffff
    out = []
    for flags, base, off, sz in secs:
        if not flags & EXECUTABLE or not sz:
            continue
        high = {}                                     # register: (index of lui, value)
        words = struct.unpack(f">{sz // 4}I", d[off:off + sz // 4 * 4])
        for i, w in enumerate(words):
            op, rs, rt, imm = w >> 26, w >> 21 & 31, w >> 16 & 31, w & 0xffff
            if op == LUI:
                high[rt] = (i, imm << 16)
                continue
            if op == ORI or op in ADDS or op in LOADS or op in STORES:
                at, value = high.get(rs, (None, 0))
                if at is not None and i - at <= NEAR:
                    value = value | imm if op == ORI else value + imm - (imm >> 15 << 16)
                    if value & 0xffffffff == target:
                        out.append(base + i * 4)
                if op not in STORES and op not in FPU:
                    high.pop(rt, None)
            elif op == 0:
                high.pop(w >> 11 & 31, None)          # rd
            elif 0x08 <= op <= 0x0e or op == 0x18:
                high.pop(rt, None)
    return out


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    target = int(sys.argv[1], 0)
    d, secs = load(ELF)
    syms = json.load(open(SYMS))
    tables = {t: sorted((s["address"] & 0xffffffff, s["name"]) for s in syms if s.get("type") == t)
              for t in ("FUNC", "OBJECT")}

    def near(pc, kind):
        table = tables[kind]
        i = bisect.bisect_right(table, (pc, "\uffff")) - 1
        if i < 0:
            return "?"
        base, name = table[i]
        return f"{name}+0x{pc - base:x}" if pc != base else name

    print(f"=== references to 0x{target & 0xffffffff:08x} ===")
    print("-- as stored 4-byte data word (function-pointer table/struct) --")
    for va in data_words(d, secs, target):
        print(f"  data@0x{va:08x}  (obj:{near(va, 'OBJECT')}) (near func:{near(va, 'FUNC')})")
    print("-- in code, after a lui --")
    for pc in code_references(d, secs, target):
        print(f"  code@0x{pc:08x}  in {near(pc, 'FUNC')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
