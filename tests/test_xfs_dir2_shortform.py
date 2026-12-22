"""Folders kept in the inode (dir2), with inode numbers above and below 32 bits.

The decoder is written from xfs_dir2_sf.h: count = all entries, i8count = inode
numbers above 32 bits, the parent's included; if it is not 0 all take 8 bytes.
"""
import random
import struct

import pytest

from pyirix.xfs import directory as d
from pyirix.xfs.inode import init_inode

SB = {"sb_versionnum": 0x2004, "sb_inodesize": 512, "sb_features2": 0}
BIG = 1 << 33


def decode(inode):
    at = inode["_data_fork_offset"]
    data = inode["_raw"][at:at + inode["di_size"]]
    count, big = data[0], data[1]
    form, size = (">Q", 8) if big else (">I", 4)
    numbers = [struct.unpack_from(form, data, 2)[0]]
    at, offset, out = 2 + size, 16, {}
    for _ in range(count):
        length, where = data[at], struct.unpack_from(">H", data, at + 1)[0]
        assert where >= offset
        offset = where + (11 + length + 7) // 8 * 8
        name = data[at + 3:at + 3 + length].decode()
        out[name], = struct.unpack_from(form, data, at + 3 + length)
        numbers.append(out[name])
        at += 3 + length + size
    assert at == len(data) and len(out) == count
    assert big == sum(n > 0xFFFFFFFF for n in numbers)
    return numbers[0], out


@pytest.mark.parametrize("parent", [128, BIG])
@pytest.mark.parametrize("seed", range(4))
def test_random_operations_against_a_model(seed, parent):
    assert d.has_dirv2(SB)
    rnd, model, full = random.Random(seed), {}, 0
    inode = init_inode(SB, 0o040755)
    d.init_dir_sf(inode, SB, parent)
    for step in range(400):
        if rnd.random() < .55 or not model:
            name = "n%d" % step + "x" * rnd.randrange(12)
            number = rnd.randrange(1, 1 << 32) + (BIG if rnd.random() < .2 else 0)
            if d._add_entry_sf_v2(inode, SB, name, number):
                model[name] = number
            else:
                full += 1
        else:
            name = rnd.choice(sorted(model))
            assert d._remove_entry_sf_v2(inode, SB, name)
            del model[name]
        assert decode(inode) == (parent, model)
        at = inode["_data_fork_offset"]
        data = inode["_raw"][at:at + inode["di_size"]]
        assert dict(d._read_dir_sf_v2(data)) == model
        assert d.read_dir_sf_parent(inode, SB) == parent
    assert full
