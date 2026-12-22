"""The debug tools find references wherever the kernel is linked, and say so if they cannot."""
import json
import struct

import pytest

from pyirix.debug import callgraph, dataref, xref
from pyirix.debug.dwarf import DwarfParser


def elf(path, sections, wide=False):
    """A big-endian ELF with (name, type, flags, address, bytes or size)."""
    names, blob, heads = b"\0", b"", []
    start = 64 if wide else 52
    form = ">IIQQQQIIQQ" if wide else ">IIIIIIIIII"
    for name, kind, flags, address, data in [*sections, (".shstrtab", 3, 0, 0, b"")]:
        size = data if isinstance(data, int) else len(data)
        at = len(names)
        names += name.encode() + b"\0"
        if name == ".shstrtab":
            data, size = names, len(names)
        heads.append(struct.pack(form, at, kind, flags, address, start + len(blob),
                                 size, 0, 0, 1, 0))
        if not isinstance(data, int):
            blob += data + bytes(-len(data) % 8)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 2, 1]) + bytes(9)
    head = ident + struct.pack(">HHI" + ("QQQ" if wide else "III") + "IHHHHHH", 2, 8, 1, 0, 0,
                               start + len(blob), 0, start, 0, 0, len(heads[0]),
                               len(heads), len(heads) - 1)
    path.write_bytes(head + blob + b"".join(heads))
    return str(path)


def words(*w):
    return struct.pack(f">{len(w)}I", *w)


@pytest.mark.parametrize("wide, base", [(False, 0x88010000), (False, 0x80002000),
                                        (True, 0xA800000020010000), (True, 0xC000000000100000)])
def test_callers_wherever_the_kernel_lies(tmp_path, monkeypatch, capsys, wide, base):
    low = base & 0xFFFFFFFF
    jal = 0x0C000000 | (low + 0x20 & 0x0FFFFFFF) >> 2
    path = elf(tmp_path / "unix", [
        (".text", 1, 6, base, words(0, jal, 0, 0, jal, 0, 0, 0, 0x03E00008, 0)),
        (".data", 1, 3, base + 0x1000, words(jal, 0)),          # not code
    ], wide)
    assert xref.call_sites(path, low + 0x20) == [low + 4, low + 16]
    (tmp_path / "s.json").write_text(json.dumps(
        [{"name": n, "address": base + o, "type": "FUNC"} for n, o in (("main", 0), ("leaf", 0x20))]))
    monkeypatch.setattr(xref, "ELF", path)
    monkeypatch.setattr(xref, "SYMS", str(tmp_path / "s.json"))
    monkeypatch.setattr("sys.argv", ["xref", "leaf"])
    assert xref.main() == 0
    assert "in main\ntotal call sites: 2" in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["xref", "nothere"])
    assert xref.main() == 2


def test_no_code_searched_is_not_no_callers(tmp_path):
    path = elf(tmp_path / "unix", [(".text", 1, 6, 0x88000000, words(0))])
    with pytest.raises(ValueError):
        xref.call_sites(path, 0xC0001000)


def test_references_in_code_and_data(tmp_path):
    target = 0x8812A344
    code = words(
        0x3C048813, 0x2484A344,         # lui a0,0x8813; addiu a0,a0,-0x5cbc
        0x3C058812, 0x34A5A344,         # lui a1,0x8812; ori a1,a1,0xa344
        0x3C028813, 0x8C43A344,         # lui v0,0x8813; lw v1,-0x5cbc(v0)
        0x3C028813, 0x00001021, 0x8C43A344,      # v0 is set anew in between
        0x3C028813, 0x2442A340, 0xAC430004)      # lui; addiu -0x5cc0; sw v1,4(v0)
    base = 0x88001000
    path = elf(tmp_path / "unix", [
        (".text", 1, 6, base, code), (".data", 1, 3, 0x88100000, words(1, target)),
        (".bss", 8, 3, 0x88200000, 0x100000)])
    d, secs = callgraph.load(path)
    assert [s[3] for s in secs if s[1] == 0x88200000] == [0]    # .bss is not in the file
    assert dataref.data_words(d, secs, target) == [0x88100004]
    # the last pair goes through an addiu to another address and is not followed
    assert dataref.code_references(d, secs, target) == [base + 4, base + 12, base + 20]


@pytest.mark.parametrize("wide", [False, True])
def test_dwarf_addresses_and_strings(tmp_path, wide):
    size = 8 if wide else 4
    address = 0xA800000020012340 if wide else 0x88012340
    form = ">Q" if wide else ">I"
    abbrev = bytes([1, 0x34, 0, 0x03, 0x0E, 0x02, 0x0A, 0, 0, 0])       # variable: strp, block1
    body = struct.pack(">H", 2) + struct.pack(form, 0) + bytes([size, 1]) \
        + struct.pack(">I", 4) + bytes([1 + size, 0x03]) + struct.pack(form, address)
    path = elf(tmp_path / "x", [
        (".debug_info", 1, 0, 0, struct.pack(">I", len(body)) + body),
        (".debug_abbrev", 1, 0, 0, abbrev), (".debug_str", 1, 0, 0, b"abc\0lbolt\0")], wide)
    (variable,) = DwarfParser(path).variables()
    assert (variable["name"], variable["addr"]) == ("lbolt", address)


def test_annotation_uses_the_whole_address():
    pytest.importorskip("capstone")
    from pyirix.debug.mips_disasm import MipsDisassembler
    code = words(0x3C08BFB8, 0x35080C00, 0x8D090004)    # lui t0; ori t0,t0,0xc00; lw t1,4(t0)
    lines = MipsDisassembler("mips3").disassemble(code, 0xBFC00000)
    assert "0xbfb80c04" in lines[2].annotation
