"""The check of a version 2 directory's blocks knows its index blocks."""
import io
import struct

import pytest

from pyirix.xfs import repair

LEAF = 32 * (1 << 30) // 4096
FREE = 2 * LEAF
DATA = struct.pack(">I", 0x58443244).ljust(16, b"\0")
BLOCK = struct.pack(">I", 0x58443242).ljust(16, b"\0")
FREEBLK = struct.pack(">I", 0x58443246).ljust(16, b"\0")


def index(magic):
    return struct.pack(">IIH", 0, 0, magic).ljust(16, b"\0")


def judge(monkeypatch, blocks, dirblklog=0):
    """`blocks`: (offset in the directory, first 16 bytes), one extent each."""
    monkeypatch.setattr(repair, "get_extents", lambda *a: [
        (off, n, 1) for n, (off, _head) in enumerate(blocks)])
    image = io.BytesIO(b"".join(h.ljust(4096, b"\0") for _o, h in blocks))
    sb = dict(sb_blocksize=4096, sb_blocklog=12, sb_agblocks=1024,
              sb_agblklog=10, sb_dirblklog=dirblklog)
    return repair._dir_block_magics_bad(image, 0, sb, {})


@pytest.mark.parametrize("blocks", [
    [(0, BLOCK)],
    [(0, DATA), (1, DATA), (LEAF, index(0xD2F1))],
    [(0, DATA), (LEAF, index(0xFEBE)), (LEAF + 1, index(0xD2FF)),
     (FREE, FREEBLK)],
])
def test_sound_directories_pass(monkeypatch, blocks):
    assert judge(monkeypatch, blocks) == ""


@pytest.mark.parametrize("blocks,part", [
    ([(0, bytes(16))], "entries"),
    ([(0, index(0xD2F1))], "entries"),      # an index block among the entries
    ([(0, DATA), (LEAF, DATA)], "index"),
    ([(0, DATA), (LEAF, index(0xFEEB))], "index"),      # version 1's magic
    ([(0, DATA), (LEAF, index(0xFEBE)), (FREE, bytes(16))], "free space"),
])
def test_a_wrong_block_is_named(monkeypatch, blocks, part):
    assert f"({part})" in judge(monkeypatch, blocks)


def test_only_the_first_part_of_a_large_block_has_a_header(monkeypatch):
    blocks = [(0, DATA), (1, bytes(16)), (2, bytes(16)), (3, DATA)]
    assert judge(monkeypatch, blocks, dirblklog=1).startswith("fsblock 2 ")
