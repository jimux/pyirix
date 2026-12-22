"""Blocks reserved for a file but never written read as zeros."""
import struct

import pytest

from pyirix.xfs import operations as ops
from pyirix.xfs.inode import get_data_fork, get_extents, read_file_data, read_inode, set_data_fork
from pyirix.xfs.ondisk import fsblock_to_offset, pack_bmbt_rec
from test_xfs_space import make  # noqa: F401  (fixture)


@pytest.mark.parametrize("tree", [False, True])
def test_unwritten_blocks_read_as_zeros(make, tree):  # noqa: F811
    f, sb = make()
    ops.create_file(f, 0, sb, "/a", b"new!" * 3 * 1024)        # three blocks
    inode = read_inode(f, 0, sb, ops.resolve_path(f, 0, sb, "/a"))
    (_, start, count), = get_extents(f, 0, sb, inode)
    assert count == 3
    records = b"".join(pack_bmbt_rec(i, start + i, 1, flag=i == 1) for i in range(3))
    if tree:                                # the same records in a tree block
        ops.create_file(f, 0, sb, "/b", b"x" * 4096)
        other = read_inode(f, 0, sb, ops.resolve_path(f, 0, sb, "/b"))
        (_, block, _), = get_extents(f, 0, sb, other)
        f.seek(fsblock_to_offset(sb, 0, block))
        f.write(b"BMAP" + struct.pack(">HHqq", 0, 3, -1, -1) + records)
        room = (len(get_data_fork(inode, sb)[0]) - 4) // 16
        records = struct.pack(">HHQ", 1, 1, 0).ljust(4 + room * 8, b"\0") + struct.pack(">Q", block)
        inode["di_format"] = 3
    inode["di_nextents"] = 3
    set_data_fork(inode, sb, records)
    assert len(get_extents(f, 0, sb, inode)) == 3              # still the file's own
    assert read_file_data(f, 0, sb, inode) == \
        b"new!" * 1024 + bytes(4096) + b"new!" * 1024


def test_a_file_that_was_only_reserved(make):  # noqa: F811
    f, sb = make()
    ops.create_file(f, 0, sb, "/a", b"old" * 1000)
    inode = read_inode(f, 0, sb, ops.resolve_path(f, 0, sb, "/a"))
    (off, start, count), = get_extents(f, 0, sb, inode)
    set_data_fork(inode, sb, pack_bmbt_rec(off, start, count, flag=1))
    assert read_file_data(f, 0, sb, inode) == bytes(3000)
